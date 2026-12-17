package pfsense_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

// Unit tests for DHCPv4 address pool parsing, form building, and lookup.

func lanPoolResponse() pfsense.DHCPv4AddressPoolResponse {
	return pfsense.DHCPv4AddressPoolResponse{
		RangeFrom:        "192.168.5.201",
		RangeTo:          "192.168.5.254",
		Description:      "Allowed devices",
		DNSServers:       []string{"192.168.5.1", ""},
		DomainSearchList: "home.example;example.com",
		MACAllow:         "10:a2:d3:a6:78:35,cc:60:23:06:b8:b9",
		CustomKeaConfig:  `{"valid-lifetime": 3600}`,
	}
}

func TestParseDHCPv4AddressPoolResponse_ParsesFields(t *testing.T) {
	pool, err := pfsense.ParseDHCPv4AddressPoolResponse("lan", lanPoolResponse())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if pool.Interface != "lan" {
		t.Fatalf("expected interface %q, got %q", "lan", pool.Interface)
	}

	if got := pool.StringifyRangeFrom(); got != "192.168.5.201" {
		t.Fatalf("expected range_from %q, got %q", "192.168.5.201", got)
	}

	if got := pool.StringifyRangeTo(); got != "192.168.5.254" {
		t.Fatalf("expected range_to %q, got %q", "192.168.5.254", got)
	}

	if got := pool.StringifyDNSServers(); len(got) != 1 || got[0] != "192.168.5.1" {
		t.Fatalf("expected DNS servers [192.168.5.1], got %v", got)
	}

	if len(pool.DomainSearchList) != 2 || pool.DomainSearchList[1] != "example.com" {
		t.Fatalf("expected two search domains, got %v", pool.DomainSearchList)
	}

	if pool.MACAllow != "10:a2:d3:a6:78:35,cc:60:23:06:b8:b9" {
		t.Fatalf("unexpected mac_allow %q", pool.MACAllow)
	}

	if pool.DenyUnknown {
		t.Fatal("expected deny_unknown to be false when unset")
	}

	if pool.Gateway.IsValid() {
		t.Fatalf("expected no gateway, got %v", pool.Gateway)
	}
}

func TestParseDHCPv4AddressPoolResponse_DenyUnknownIsPresenceBased(t *testing.T) {
	resp := lanPoolResponse()
	enabled := "enabled"
	resp.DenyUnknown = &enabled

	pool, err := pfsense.ParseDHCPv4AddressPoolResponse("lan", resp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !pool.DenyUnknown {
		t.Fatal("expected deny_unknown to be true when present")
	}
}

func TestParseDHCPv4AddressPoolResponse_RejectsInvalidAddress(t *testing.T) {
	resp := lanPoolResponse()
	resp.RangeTo = "not-an-ip"

	if _, err := pfsense.ParseDHCPv4AddressPoolResponse("lan", resp); !errors.Is(err, pfsense.ErrUnableToParse) {
		t.Fatalf("expected ErrUnableToParse, got %v", err)
	}
}

func TestDHCPv4AddressPoolFormValues_PostsManagedFields(t *testing.T) {
	pool, err := pfsense.ParseDHCPv4AddressPoolResponse("lan", lanPoolResponse())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	values := pfsense.DHCPv4AddressPoolFormValues(pool)

	want := map[string]string{
		"if":                "lan",
		"range_from":        "192.168.5.201",
		"range_to":          "192.168.5.254",
		"descr":             "Allowed devices",
		"dns1":              "192.168.5.1",
		"domainsearchlist":  "home.example;example.com",
		"mac_allow":         "10:a2:d3:a6:78:35,cc:60:23:06:b8:b9",
		"mac_deny":          "",
		"gateway":           "",
		"custom_kea_config": `{"valid-lifetime": 3600}`,
		"save":              "Save",
	}

	for field, expected := range want {
		if !values.Has(field) {
			t.Fatalf("expected field %q to be posted", field)
		}

		if got := values.Get(field); got != expected {
			t.Fatalf("field %q: expected %q, got %q", field, expected, got)
		}
	}

	for _, field := range []string{"dns2", "wins1", "ntp1", "denyunknown"} {
		if values.Has(field) {
			t.Fatalf("expected field %q to be omitted, got %q", field, values.Get(field))
		}
	}
}

func TestDHCPv4AddressPoolFormValues_DenyUnknownPostsEnabled(t *testing.T) {
	values := pfsense.DHCPv4AddressPoolFormValues(pfsense.DHCPv4AddressPool{Interface: "lan", DenyUnknown: true})

	if got := values.Get("denyunknown"); got != "enabled" {
		t.Fatalf("expected denyunknown %q, got %q", "enabled", got)
	}
}

func TestDHCPv4AddressPools_GetControlIDByRangeFrom(t *testing.T) {
	pools := pfsense.DHCPv4AddressPools{
		{Interface: "lan", RangeFrom: netip.MustParseAddr("192.168.5.201")},
		{Interface: "lan", RangeFrom: netip.MustParseAddr("192.168.5.230")},
	}

	controlID, err := pools.GetControlIDByRangeFrom(netip.MustParseAddr("192.168.5.230"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if *controlID != 1 {
		t.Fatalf("expected control ID 1, got %d", *controlID)
	}

	pool, err := pools.GetByRangeFrom(netip.MustParseAddr("192.168.5.201"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if pool.StringifyRangeFrom() != "192.168.5.201" {
		t.Fatalf("expected pool starting at 192.168.5.201, got %s", pool.StringifyRangeFrom())
	}
}

func TestDHCPv4AddressPools_GetControlIDByRangeFrom_NotFound(t *testing.T) {
	pools := pfsense.DHCPv4AddressPools{{Interface: "lan", RangeFrom: netip.MustParseAddr("192.168.5.201")}}

	if _, err := pools.GetControlIDByRangeFrom(netip.MustParseAddr("192.168.5.10")); !errors.Is(err, pfsense.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	var empty pfsense.DHCPv4AddressPools
	if _, err := empty.GetByRangeFrom(netip.MustParseAddr("192.168.5.201")); !errors.Is(err, pfsense.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for empty pools, got %v", err)
	}
}

func TestDHCPv4AddressPool_Setters_RejectInvalidInput(t *testing.T) {
	var pool pfsense.DHCPv4AddressPool

	if err := pool.SetDNSServers([]string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}); !errors.Is(err, pfsense.ErrClientValidation) {
		t.Fatalf("expected ErrClientValidation for 5 DNS servers, got %v", err)
	}

	if err := pool.SetWINSServers([]string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}); !errors.Is(err, pfsense.ErrClientValidation) {
		t.Fatalf("expected ErrClientValidation for 3 WINS servers, got %v", err)
	}

	if err := pool.SetKeaCustomConfig("{not json"); !errors.Is(err, pfsense.ErrClientValidation) {
		t.Fatalf("expected ErrClientValidation for invalid JSON, got %v", err)
	}

	if err := pool.SetGateway("300.1.1.1"); err == nil {
		t.Fatal("expected error for invalid gateway")
	}
}

func TestDHCPv4AddressPool_SetDNSServers_ReplacesExisting(t *testing.T) {
	var pool pfsense.DHCPv4AddressPool

	if err := pool.SetDNSServers([]string{"1.1.1.1"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if err := pool.SetDNSServers([]string{"9.9.9.9"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if got := pool.StringifyDNSServers(); len(got) != 1 || got[0] != "9.9.9.9" {
		t.Fatalf("expected [9.9.9.9], got %v", got)
	}
}
