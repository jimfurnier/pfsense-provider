package pfsense_test

import (
	"errors"
	"testing"

	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

// Unit tests for the Kea DNS registration policies of the DHCPv4 server.

func TestDHCPv4ServerFormValues_PostsDNSRegistrationPolicies(t *testing.T) {
	srv := pfsense.DHCPv4Server{
		Interface:                  "lan",
		Enable:                     true,
		DNSRegistrationPolicy:      pfsense.DHCPv4DNSRegistrationPolicyEnable,
		EarlyDNSRegistrationPolicy: pfsense.DHCPv4DNSRegistrationPolicyDisable,
	}

	values := pfsense.DHCPv4ServerFormValues(srv)

	if got := values.Get("dnsregpolicy"); got != "enable" {
		t.Fatalf("expected dnsregpolicy %q, got %q", "enable", got)
	}

	if got := values.Get("earlydnsregpolicy"); got != "disable" {
		t.Fatalf("expected earlydnsregpolicy %q, got %q", "disable", got)
	}
}

func TestDHCPv4ServerFormValues_UnsetPoliciesPostDefault(t *testing.T) {
	values := pfsense.DHCPv4ServerFormValues(pfsense.DHCPv4Server{Interface: "lan"})

	for _, field := range []string{"dnsregpolicy", "earlydnsregpolicy"} {
		if !values.Has(field) {
			t.Fatalf("expected %s to always be posted", field)
		}

		if got := values.Get(field); got != pfsense.DHCPv4DNSRegistrationPolicyDefault {
			t.Fatalf("expected %s %q, got %q", field, pfsense.DHCPv4DNSRegistrationPolicyDefault, got)
		}
	}
}

func TestParseDHCPv4ServerResponse_ReadsDNSRegistrationPolicies(t *testing.T) {
	enabled := ""
	resp := pfsense.DHCPv4ServerResponse{
		Enable:            &enabled,
		RangeFrom:         "192.168.5.101",
		RangeTo:           "192.168.5.200",
		DNSRegPolicy:      "enable",
		EarlyDNSRegPolicy: "default",
	}

	srv, err := pfsense.ParseDHCPv4ServerResponse("lan", resp)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if srv.DNSRegistrationPolicy != "enable" {
		t.Fatalf("expected DNSRegistrationPolicy %q, got %q", "enable", srv.DNSRegistrationPolicy)
	}

	if srv.EarlyDNSRegistrationPolicy != "default" {
		t.Fatalf("expected EarlyDNSRegistrationPolicy %q, got %q", "default", srv.EarlyDNSRegistrationPolicy)
	}
}

func TestParseDHCPv4ServerResponse_UnsetPoliciesReadAsDefault(t *testing.T) {
	srv, err := pfsense.ParseDHCPv4ServerResponse("opt2", pfsense.DHCPv4ServerResponse{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if srv.DNSRegistrationPolicy != pfsense.DHCPv4DNSRegistrationPolicyDefault {
		t.Fatalf("expected DNSRegistrationPolicy %q, got %q", pfsense.DHCPv4DNSRegistrationPolicyDefault, srv.DNSRegistrationPolicy)
	}

	if srv.EarlyDNSRegistrationPolicy != pfsense.DHCPv4DNSRegistrationPolicyDefault {
		t.Fatalf("expected EarlyDNSRegistrationPolicy %q, got %q", pfsense.DHCPv4DNSRegistrationPolicyDefault, srv.EarlyDNSRegistrationPolicy)
	}
}

func TestParseDHCPv4ServerResponse_RejectsUnknownPolicy(t *testing.T) {
	_, err := pfsense.ParseDHCPv4ServerResponse("lan", pfsense.DHCPv4ServerResponse{DNSRegPolicy: "sometimes"})
	if !errors.Is(err, pfsense.ErrUnableToParse) {
		t.Fatalf("expected ErrUnableToParse, got %v", err)
	}
}

func TestDHCPv4Server_SetDNSRegistrationPolicy_RejectsUnknownValue(t *testing.T) {
	var srv pfsense.DHCPv4Server

	if err := srv.SetDNSRegistrationPolicy("always"); !errors.Is(err, pfsense.ErrClientValidation) {
		t.Fatalf("expected ErrClientValidation, got %v", err)
	}

	if err := srv.SetEarlyDNSRegistrationPolicy("always"); !errors.Is(err, pfsense.ErrClientValidation) {
		t.Fatalf("expected ErrClientValidation, got %v", err)
	}
}
