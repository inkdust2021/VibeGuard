package defaultrules_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/inkdust2021/vibeguard/internal/defaultrules"
	"github.com/inkdust2021/vibeguard/internal/pii_next/rulelist"
)

func TestDefaultRulesCryptoNano(t *testing.T) {
	rec, err := rulelist.Parse(bytes.NewReader(defaultrules.DefaultRules), rulelist.ParseOptions{Name: "default"})
	if err != nil {
		t.Fatalf("parse default rules: %v", err)
	}

	// The Nano genesis account and the burn address, both published.
	const genesis = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"
	const burn = "nano_1111111111111111111111111111111111111111111111111111hifc8npp"

	cases := []struct{ name, text, want string }{
		{"prose", "send 1 XNO to " + genesis + " please", genesis},
		{"burn", burn, burn},
		{"legacy prefix", "xrb_" + genesis[5:], "xrb_" + genesis[5:]},
		{"json", `{"account":"` + genesis + `"}`, genesis},
		{"too short", genesis[:len(genesis)-1], ""},
		{"letter v is not in the alphabet", genesis[:len(genesis)-1] + "v", ""},
		{"glued to a word", "x" + genesis, ""},
		{"too long", genesis + "1", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, m := range rec.Recognize([]byte(tc.text)) {
				if m.Category == "CRYPTO" {
					got = append(got, tc.text[m.Start:m.End])
				}
			}
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected CRYPTO match %q", got)
				}
				return
			}
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("CRYPTO matches = %q, want [%q]", got, tc.want)
			}
		})
	}

	for _, sep := range []string{",", " ", "\n", ", "} {
		text := genesis + sep + burn
		var got []string
		for _, m := range rec.Recognize([]byte(text)) {
			if m.Category == "CRYPTO" {
				got = append(got, text[m.Start:m.End])
			}
		}
		if !slices.Equal(got, []string{genesis, burn}) {
			t.Errorf("separator %q: got %q, want both addresses", sep, got)
		}
	}

	// The existing Bitcoin and Ethereum rules still match.
	for _, addr := range []string{"1BoatSLRHtKNngkdXEeobR76b53LETtpyT", "0x52908400098527886E0F7030069857D2E4169EE7"} {
		n := 0
		for _, m := range rec.Recognize([]byte("wallet " + addr)) {
			if m.Category == "CRYPTO" {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("%s: %d CRYPTO matches", addr, n)
		}
	}
}
