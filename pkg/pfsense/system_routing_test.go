package pfsense_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

// Unit tests for SystemRouting default gateway validation.

func TestSystemRouting_SetDefaultGateway_AcceptsValidValues(t *testing.T) {
	values := []string{
		pfsense.DefaultGatewayAutomatic,
		pfsense.DefaultGatewayNone,
		"WAN_FROG_DHCP",
		"WanWithStarLinkBackup",
		"_gw",
		strings.Repeat("a", 31),
	}

	for _, value := range values {
		t.Run(value, func(t *testing.T) {
			var routing pfsense.SystemRouting

			if err := routing.SetDefaultGatewayIPv4(value); err != nil {
				t.Fatalf("SetDefaultGatewayIPv4(%q) returned error: %v", value, err)
			}

			if routing.DefaultGatewayIPv4 != value {
				t.Fatalf("expected DefaultGatewayIPv4 %q, got %q", value, routing.DefaultGatewayIPv4)
			}

			if err := routing.SetDefaultGatewayIPv6(value); err != nil {
				t.Fatalf("SetDefaultGatewayIPv6(%q) returned error: %v", value, err)
			}

			if routing.DefaultGatewayIPv6 != value {
				t.Fatalf("expected DefaultGatewayIPv6 %q, got %q", value, routing.DefaultGatewayIPv6)
			}
		})
	}
}

func TestSystemRouting_SetDefaultGateway_RejectsInvalidValues(t *testing.T) {
	values := map[string]string{
		"empty":         "",
		"too long":      strings.Repeat("a", 32),
		"leading digit": "1WAN",
		"hyphen":        "WAN-1",
		"space":         "WAN 1",
		"pipe":          "WAN|1",
	}

	for name, value := range values {
		t.Run(name, func(t *testing.T) {
			routing := pfsense.SystemRouting{
				DefaultGatewayIPv4: pfsense.DefaultGatewayAutomatic,
				DefaultGatewayIPv6: pfsense.DefaultGatewayNone,
			}

			err := routing.SetDefaultGatewayIPv4(value)
			if !errors.Is(err, pfsense.ErrClientValidation) {
				t.Fatalf("SetDefaultGatewayIPv4(%q): expected ErrClientValidation, got %v", value, err)
			}

			if routing.DefaultGatewayIPv4 != pfsense.DefaultGatewayAutomatic {
				t.Fatalf("expected DefaultGatewayIPv4 to stay %q, got %q", pfsense.DefaultGatewayAutomatic, routing.DefaultGatewayIPv4)
			}

			err = routing.SetDefaultGatewayIPv6(value)
			if !errors.Is(err, pfsense.ErrClientValidation) {
				t.Fatalf("SetDefaultGatewayIPv6(%q): expected ErrClientValidation, got %v", value, err)
			}

			if routing.DefaultGatewayIPv6 != pfsense.DefaultGatewayNone {
				t.Fatalf("expected DefaultGatewayIPv6 to stay %q, got %q", pfsense.DefaultGatewayNone, routing.DefaultGatewayIPv6)
			}
		})
	}
}

func TestSystemRouting_DefaultGatewayKeywords(t *testing.T) {
	got := pfsense.SystemRouting{}.DefaultGatewayKeywords()
	want := []string{pfsense.DefaultGatewayAutomatic, pfsense.DefaultGatewayNone}

	if len(got) != len(want) {
		t.Fatalf("expected %v, got %v", want, got)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("expected %v, got %v", want, got)
		}
	}
}
