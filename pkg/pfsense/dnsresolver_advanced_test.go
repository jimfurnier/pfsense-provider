package pfsense

import "testing"

func TestParseDNSResolverAdvancedResponse_InfraKeepProbing(t *testing.T) {
	tests := []struct {
		stored string
		want   bool
	}{
		{"enabled", true},
		{"disabled", false},
		{"", true}, // pfSense treats a missing value as enabled
	}

	for _, tt := range tests {
		got := parseDNSResolverAdvancedResponse(dnsResolverAdvancedResponse{InfraKeepProbing: tt.stored})
		if got.InfraKeepProbing != tt.want {
			t.Errorf("infra_keep_probing %q parsed as %v, want %v", tt.stored, got.InfraKeepProbing, tt.want)
		}
	}
}

func TestParseDNSResolverAdvancedResponse_DNS64(t *testing.T) {
	set := ""

	got := parseDNSResolverAdvancedResponse(dnsResolverAdvancedResponse{DNS64: &set, AllowDNS64ForLocalhost: &set, DNS64Prefix: "64:ff9b::/96"})
	if !got.DNS64 || !got.AllowDNS64ForLocalhost || got.DNS64Prefix != "64:ff9b::/96" {
		t.Errorf("unexpected DNS64 settings %+v", got)
	}

	got = parseDNSResolverAdvancedResponse(dnsResolverAdvancedResponse{})
	if got.DNS64 || got.AllowDNS64ForLocalhost {
		t.Errorf("absent DNS64 settings parsed as set: %+v", got)
	}
}

func TestDNSResolverAdvancedFormValues_DNS64FieldNames(t *testing.T) {
	values := dnsResolverAdvancedFormValues(DNSResolverAdvanced{
		DNS64:                  true,
		DNS64Prefix:            "64:ff9b::/96",
		AllowDNS64ForLocalhost: true,
		InfraKeepProbing:       true,
	})

	for field, want := range map[string]string{
		"dns64_enable":              "yes",
		"dns64_prefix":              "64:ff9b::/96",
		"allow_dns64_for_localhost": "yes",
		"infra_keep_probing":        "yes",
	} {
		if got := values.Get(field); got != want {
			t.Errorf("form field %q = %q, want %q", field, got, want)
		}
	}

	if values.Has("dns64") || values.Has("dns64prefix") {
		t.Errorf("form posts stale DNS64 field names: %v", values)
	}

	values = dnsResolverAdvancedFormValues(DNSResolverAdvanced{})
	for _, field := range []string{"dns64_enable", "allow_dns64_for_localhost", "infra_keep_probing"} {
		if values.Has(field) {
			t.Errorf("unchecked field %q posted", field)
		}
	}
}
