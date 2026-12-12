#!/usr/bin/env python3
"""Exercise a built CLI against loopback fixtures, including an ungraceful restart."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, suppress
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time

VALUE = 'VG-SYNTHETIC "quoted" O\'Brien \\ 文件 513f'
PREFIX = "__VG_"
RELOADED_PREFIX = "__RUNTIME_"
NETWORK_ERRORS = (OSError, http.client.HTTPException)


def ws_frame(opcode, payload, mask=None):
    if not isinstance(payload, bytes):
        payload = json.dumps(payload).encode()
    marker = 0x80 if mask else 0
    size = len(payload)
    if size < 126:
        header = bytes((0x80 | opcode, marker | size))
    else:
        header = bytes((0x80 | opcode, marker | 126)) + struct.pack("!H", size)
    if mask:
        return header + mask + bytes(value ^ mask[i % 4] for i, value in enumerate(payload))
    return header + payload


def ws_read(reader):
    header = reader.read(2)
    if len(header) != 2:
        raise EOFError("WebSocket ended before a complete frame")
    opcode, size = header[0] & 15, header[1] & 127
    if size == 126:
        size = struct.unpack("!H", reader.read(2))[0]
    masked = header[1] & 128
    mask = reader.read(4) if masked else b""
    payload = reader.read(size)
    if len(payload) != size:
        raise EOFError("WebSocket ended inside a frame")
    if masked:
        payload = bytes(value ^ mask[i % 4] for i, value in enumerate(payload))
    return opcode, payload, bool(masked)


class Upstream(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.headers.get("Upgrade", "").lower() != "websocket":
            self.send_error(404)
            return
        key = self.headers["Sec-WebSocket-Key"].encode()
        accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept.decode())
        self.end_headers()
        opcode, payload, masked = ws_read(self.rfile)
        token = json.loads(payload)["input"]
        if opcode != 1 or not masked or not token.startswith((PREFIX, RELOADED_PREFIX)) or "_FIXTURE_" not in token:
            self.connection.sendall(ws_frame(8, struct.pack("!H", 1008)))
            return
        item = {"type": "function_call", "name": "Read", "id": "fc_fixture"}
        channel = {"item_id": item["id"], "output_index": 0}
        args = json.dumps({"value": token})
        cut = args.index(token) + 7

        def send(kind, **fields):
            self.connection.sendall(ws_frame(1, {"type": kind, **channel, **fields}))

        send("response.output_item.added", item=item)
        send("response.function_call_arguments.delta", delta=args[:cut])
        if self.path.endswith("/ws-interrupted"):
            return
        self.connection.sendall(ws_frame(9, b"fixture"))
        send("response.function_call_arguments.delta", delta=args[cut:])
        send("response.function_call_arguments.done", arguments=args)
        self.connection.sendall(ws_frame(8, struct.pack("!H", 1000)))

    def do_POST(self):
        value = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["input"]
        if not value.isascii():
            self.send_error(422, "fixture expected an ASCII placeholder")
            return
        if self.path.endswith("/disconnect"):
            self.connection.shutdown(socket.SHUT_RDWR)
            self.close_connection = True
            return
        if self.path.endswith("/hold"):
            self.server.waiting.release()
            if not self.server.release.wait(15):
                return

        media = "application/json"
        data = json.dumps({"value": value}).encode()
        if self.path.endswith("/sse"):
            media = "text/event-stream"
            args = json.dumps({"value": value})
            cut = args.index(value) + 7
            parts = [
                {"type": "content_block_start", "index": 0,
                 "content_block": {"type": "tool_use", "name": "Read", "input": {}}},
                *({"type": "content_block_delta", "index": 0,
                   "delta": {"type": "input_json_delta", "partial_json": fragment}}
                  for fragment in (args[:cut], args[cut:])),
                {"type": "content_block_stop", "index": 0},
            ]
            data = "".join(f"data: {json.dumps(part)}\n\n" for part in parts).encode()

        self.send_response(200)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Fixture-Input", value)
        self.end_headers()
        with suppress(BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.wfile.write(data)


@contextmanager
def local_upstream():
    with ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as server:
        server.waiting = threading.Semaphore(0)
        server.release = threading.Event()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.release.set()
            server.shutdown()
            thread.join()


class Proxy:
    def __init__(self, binary, directory, upstream, variant):
        self.binary = binary
        self.directory = directory
        self.upstream = upstream
        self.config = directory / "config.yaml"
        self.wal = directory / "session.wal"
        self.audit = directory / "audit.db"
        self.variant = variant
        self.process = None
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            self.port = listener.getsockname()[1]

    def configure(self, prefix):
        config = {
            "proxy": {"listen": f"127.0.0.1:{self.port}", "placeholder_prefix": prefix,
                      "websocket_redaction_beta": True},
            "patterns": {"keywords": [{"value": VALUE, "category": "FIXTURE"}], "rule_lists": []},
            "session": {"wal_enabled": True, "wal_path": str(self.wal)},
            "log": {"file": str(self.directory / "proxy.log"), "level": "warn"},
            "cleanup": {"session_wal": {"enabled": True, "interval": "1m"}},
            "audit_db": {"enabled": self.variant == "full", "path": str(self.audit)},
        }
        pending = self.config.with_suffix(".pending")
        pending.write_text(json.dumps(config), encoding="utf-8")
        pending.replace(self.config)

    def start(self):
        env = dict(os.environ, HOME=str(self.directory), USERPROFILE=str(self.directory),
                   VIBEGUARD_CONFIG=str(self.config))
        with (self.directory / "process.log").open("ab") as output:
            self.process = subprocess.Popen(
                [str(self.binary), "--config", str(self.config), "start", "--foreground"],
                cwd=self.directory, env=env, stdout=output, stderr=subprocess.STDOUT,
            )
        until = time.monotonic() + 20
        while time.monotonic() < until and self.process.poll() is None:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.25):
                    return
            except OSError:
                time.sleep(0.05)
        log = (self.directory / "process.log").read_text(encoding="utf-8", errors="replace")
        raise AssertionError(f"CLI did not start: {log[-3000:]}")

    def kill(self):
        if self.process is not None:
            self.process.kill()
            self.process.wait(timeout=10)
            self.process = None

    def request(self, mode="json", value=VALUE):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            url = f"http://127.0.0.1:{self.upstream.server_port}/v1/fixture/{mode}"
            conn.request("POST", url, json.dumps({"input": value}), {"Content-Type": "application/json"})
            response = conn.getresponse()
            token = response.getheader("X-Fixture-Input")
            data = response.read()
            if response.status != 200:
                if mode == "disconnect" and response.status >= 500:
                    return None
                raise AssertionError(f"unexpected HTTP status {response.status} for {mode}")
            if mode == "sse":
                events = [json.loads(line[6:]) for line in data.splitlines() if line.startswith(b"data: ")]
                args = "".join(event["delta"]["partial_json"] for event in events
                               if event["type"] == "content_block_delta")
                data = args
            if json.loads(data)["value"] != VALUE or not token or "_FIXTURE_" not in token:
                raise AssertionError(f"{mode} did not redact and restore the synthetic value")
            return token
        finally:
            conn.close()

    def await_prefix(self, prefix):
        until = time.monotonic() + 10
        while time.monotonic() < until:
            token = self.request()
            if token.startswith(prefix):
                return token
            time.sleep(0.05)
        raise AssertionError(f"configuration did not reload to {prefix}")

    def websocket(self, interrupted=False):
        target = "ws-interrupted" if interrupted else "ws"
        address = f"127.0.0.1:{self.upstream.server_port}"
        key = base64.b64encode(os.urandom(16)).decode()
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as conn, conn.makefile("rb") as reader:
            conn.sendall(f"GET http://{address}/v1/fixture/{target} HTTP/1.1\r\n"
                         f"Host: {address}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                         f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n".encode())
            status = reader.readline(4096).split()
            assert len(status) > 1 and status[1] == b"101", f"WebSocket upgrade failed: {status}"
            while reader.readline(4096).strip():
                pass
            conn.sendall(ws_frame(1, {"type": "response.create", "input": VALUE}, os.urandom(4)))
            merged, ping, final = "", False, None
            while True:
                opcode, payload, masked = ws_read(reader)
                assert not masked, "proxy masked a server frame"
                if opcode == 8:
                    assert payload == struct.pack("!H", 1000) and not interrupted
                    break
                if opcode == 9:
                    ping = payload == b"fixture"
                    continue
                assert opcode == 1
                event = json.loads(payload)
                if event["type"] == "response.function_call_arguments.delta":
                    if interrupted:
                        return
                    merged += event["delta"]
                elif event["type"] == "response.function_call_arguments.done":
                    final = event["arguments"]
            assert ping and final and json.loads(final) == json.loads(merged) == {"value": VALUE}

    def check_audit(self):
        if self.variant == "full":
            with closing(sqlite3.connect(self.audit)) as db:
                if db.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 0:
                    raise AssertionError("Full build did not persist audit entries")


def smoke(proxy):
    first = proxy.request()
    assert first.startswith(PREFIX)
    assert proxy.request("sse") == first
    assert proxy.wal.stat().st_size > 0 and VALUE.encode() not in proxy.wal.read_bytes()
    proxy.check_audit()
    proxy.kill()
    proxy.start()
    assert proxy.request(value=first) == first, "WAL did not restore a persisted token after restart"
    proxy.configure(RELOADED_PREFIX)
    token = proxy.await_prefix(RELOADED_PREFIX)
    disconnect_upstream(proxy)
    assert proxy.request("sse") == token
    proxy.websocket(interrupted=True)
    proxy.websocket()
    print(f"{proxy.variant} JSON, SSE, WebSocket upgrade/reconnect, upstream disconnect, "
          "hard restart, WAL, and file reload passed", flush=True)


def disconnect_upstream(proxy):
    with suppress(*NETWORK_ERRORS):
        assert proxy.request("disconnect") is None


def stress(proxy, seconds):
    stop = threading.Event()
    restarted = threading.Condition()
    epoch = 0

    def worker():
        good = interrupted = 0
        while not stop.is_set():
            with restarted:
                before = epoch
            try:
                proxy.request("sse" if good % 4 == 0 else "json")
            except NETWORK_ERRORS:
                with restarted:
                    if before == epoch and epoch % 2 == 0:
                        raise
                    interrupted += 1
                    restarted.wait_for(lambda: epoch % 2 == 0 or stop.is_set(), timeout=12)
            else:
                good += 1
            stop.wait(0.04)
        return good, interrupted

    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=20) as pool:
        workers = [pool.submit(worker) for _ in range(16)]
        try:
            rounds = 0
            until = started + seconds
            while time.monotonic() < until:
                prefix = PREFIX if rounds % 2 == 0 else RELOADED_PREFIX
                proxy.upstream.release.clear()
                holds = [pool.submit(proxy.request, "hold") for _ in range(4)]
                try:
                    for _ in holds:
                        assert proxy.upstream.waiting.acquire(timeout=6), "request never reached upstream"
                    proxy.configure(prefix)
                    token = proxy.await_prefix(prefix)
                    disconnect_upstream(proxy)
                    with restarted:
                        epoch += 1
                    proxy.kill()
                    proxy.start()
                    for pending in holds:
                        try:
                            pending.result(timeout=7)
                        except NETWORK_ERRORS:
                            pass
                        else:
                            raise AssertionError("a deliberately severed request reported success")
                    assert proxy.request(value=token) == token, "WAL replay failed during sustained load"
                finally:
                    proxy.upstream.release.set()
                    with restarted:
                        if epoch % 2:
                            epoch += 1
                            restarted.notify_all()
                rounds += 1
                stop.wait(min(8, max(0, until - time.monotonic())))
        finally:
            stop.set()
            with restarted:
                restarted.notify_all()
        total = [future.result() for future in workers]
    good, dropped = map(sum, zip(*total))
    assert good >= 16 and rounds >= 1
    print(f"{time.monotonic()-started:.1f}s, {good} clean requests, {rounds} reload/crash/restart cycles, "
          f"{rounds * 4} held requests severed, {dropped} additional reconnects", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--variant", choices=("lite", "full"), default="lite")
    parser.add_argument("--stress-seconds", type=int, default=0)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    subprocess.run([str(binary), "version"], check=True, timeout=10)
    with tempfile.TemporaryDirectory(prefix="vibeguard-runtime-") as directory, local_upstream() as upstream:
        proxy = Proxy(binary, Path(directory), upstream, args.variant)
        proxy.configure(PREFIX)
        try:
            proxy.start()
            smoke(proxy)
            if args.stress_seconds:
                stress(proxy, args.stress_seconds)
        finally:
            proxy.kill()


if __name__ == "__main__":
    main()
