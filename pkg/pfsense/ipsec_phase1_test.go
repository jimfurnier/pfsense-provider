package pfsense

import (
	"encoding/json"
	"testing"
)

func TestIPsecPhase1_Mode(t *testing.T) {
	if got := parseIPsecPhase1Response(ipsecPhase1Response{IKEType: "ikev1", Mode: "main"}); got.Mode != "main" {
		t.Errorf("mode parsed as %q, want main", got.Mode)
	}

	if got := ipsecPhase1FormValues(IPsecPhase1{IKEType: "ikev1", Mode: "aggressive"}).Get("mode"); got != "aggressive" {
		t.Errorf("form mode = %q, want aggressive", got)
	}

	if values := ipsecPhase1FormValues(IPsecPhase1{IKEType: "ikev2"}); values.Has("mode") {
		t.Errorf("unset mode posted: %v", values.Get("mode"))
	}
}

func TestIPsecPhase1Response_EncryptionFormats(t *testing.T) {
	for name, raw := range map[string]string{
		"empty string": `{"ikeid": "2", "encryption": ""}`,
		"single item":  `{"ikeid": "2", "encryption": {"item": {"encryption-algorithm": {"name": "aes", "keylen": "256"}, "hash-algorithm": "sha256", "dhgroup": "14"}}}`,
		"item list":    `{"ikeid": "2", "encryption": {"item": [{"encryption-algorithm": {"name": "aes", "keylen": "256"}, "hash-algorithm": "sha256", "dhgroup": "14"}, {"encryption-algorithm": {"name": "aes128gcm", "keylen": "128"}, "hash-algorithm": "sha256", "dhgroup": "19"}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var resp ipsecPhase1Response
			if err := json.Unmarshal([]byte(raw), &resp); err != nil {
				t.Fatal(err)
			}

			got := parseIPsecPhase1Response(resp).Encryption
			want := map[string]int{"empty string": 0, "single item": 1, "item list": 2}[name]
			if len(got) != want {
				t.Errorf("got %d encryption items, want %d", len(got), want)
			}
		})
	}

	var resp ipsecPhase1Response
	if err := json.Unmarshal([]byte(`{"encryption": "garbage"}`), &resp); err == nil {
		t.Errorf("non-empty string encryption accepted")
	}
}
