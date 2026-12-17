package provider_test

// Unit tests for the DHCP address pool, DHCP server, and DHCP backend schemas.
// They run without a pfSense connection.

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/defaults"
	"github.com/marshallford/terraform-provider-pfsense/internal/provider"
)

func resourceSchema(t *testing.T, newResource func() resource.Resource) schema.Schema {
	t.Helper()

	resp := &resource.SchemaResponse{}
	newResource().Schema(context.Background(), resource.SchemaRequest{}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema diagnostics: %v", resp.Diagnostics)
	}

	return resp.Schema
}

func TestDHCPv4AddressPoolResourceSchema_IdentityRequiresReplace(t *testing.T) {
	s := resourceSchema(t, provider.NewDHCPv4AddressPoolResource)

	for _, name := range []string{"interface", "range_from"} {
		attr, ok := s.Attributes[name].(schema.StringAttribute)
		if !ok {
			t.Fatalf("expected %s to be a string attribute", name)
		}

		if !attr.Required {
			t.Fatalf("expected %s to be required", name)
		}

		if len(attr.PlanModifiers) == 0 {
			t.Fatalf("expected %s to require replacement", name)
		}
	}
}

func TestDHCPv4AddressPoolResourceSchema_ApplyDefaultsToTrue(t *testing.T) {
	s := resourceSchema(t, provider.NewDHCPv4AddressPoolResource)

	apply, ok := s.Attributes["apply"].(schema.BoolAttribute)
	if !ok || apply.Default == nil {
		t.Fatal("expected apply to be a bool attribute with a default")
	}

	defaultResp := &defaults.BoolResponse{}
	apply.Default.DefaultBool(context.Background(), defaults.BoolRequest{}, defaultResp)

	if !defaultResp.PlanValue.ValueBool() {
		t.Fatalf("expected apply to default to true, got %v", defaultResp.PlanValue)
	}
}

func TestParseDHCPv4AddressPoolImportID_Valid(t *testing.T) {
	iface, rangeFrom, err := provider.ParseDHCPv4AddressPoolImportID("lan,192.168.5.201")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if iface != "lan" {
		t.Fatalf("expected interface %q, got %q", "lan", iface)
	}

	if rangeFrom.String() != "192.168.5.201" {
		t.Fatalf("expected range_from %q, got %q", "192.168.5.201", rangeFrom)
	}
}

func TestParseDHCPv4AddressPoolImportID_Invalid(t *testing.T) {
	for _, id := range []string{"", "lan", "lan,", ",192.168.5.201", "lan,192.168.5.201,extra", "lan,not-an-ip", "lan,fd00::1"} {
		t.Run(id, func(t *testing.T) {
			if _, _, err := provider.ParseDHCPv4AddressPoolImportID(id); err == nil {
				t.Fatalf("expected error for import ID %q", id)
			}
		})
	}
}

func TestDHCPv4ServerResourceSchema_DNSRegistrationPoliciesDefault(t *testing.T) {
	s := resourceSchema(t, provider.NewDHCPv4ServerResource)

	for _, name := range []string{"dns_registration_policy", "early_dns_registration_policy"} {
		attr, ok := s.Attributes[name].(schema.StringAttribute)
		if !ok || attr.Default == nil {
			t.Fatalf("expected %s to be a string attribute with a default", name)
		}

		defaultResp := &defaults.StringResponse{}
		attr.Default.DefaultString(context.Background(), defaults.StringRequest{}, defaultResp)

		if got := defaultResp.PlanValue.ValueString(); got != "default" {
			t.Fatalf("expected %s to default to %q, got %q", name, "default", got)
		}
	}
}

func TestDhcpBackendResource_SupportsImport(t *testing.T) {
	if _, ok := provider.NewDhcpBackendResource().(resource.ResourceWithImportState); !ok {
		t.Fatal("expected pfsense_dhcp_backend to support import")
	}
}
