package provider_test

// Unit tests for pfsense_interface configuration validation and apply-only updates.
// They run without a real pfSense connection.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/marshallford/terraform-provider-pfsense/internal/provider"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

func interfaceResourceSchema(t *testing.T) schema.Schema {
	t.Helper()

	resp := &resource.SchemaResponse{}
	provider.NewInterfaceResource().Schema(context.Background(), resource.SchemaRequest{}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema diagnostics: %v", resp.Diagnostics)
	}

	return resp.Schema
}

// interfaceResourceValue builds an object for the resource schema, leaving unspecified attributes null.
func interfaceResourceValue(t *testing.T, s schema.Schema, values map[string]tftypes.Value) tftypes.Value {
	t.Helper()

	objectType, ok := s.Type().TerraformType(context.Background()).(tftypes.Object)
	if !ok {
		t.Fatal("expected the interface schema to be an object")
	}

	attributes := make(map[string]tftypes.Value, len(objectType.AttributeTypes))
	for name, attributeType := range objectType.AttributeTypes {
		attributes[name] = tftypes.NewValue(attributeType, nil)
	}

	for name, value := range values {
		if _, ok := attributes[name]; !ok {
			t.Fatalf("unknown interface attribute %q", name)
		}

		attributes[name] = value
	}

	return tftypes.NewValue(objectType, attributes)
}

func validateInterfaceConfig(t *testing.T, values map[string]tftypes.Value) diag.Diagnostics {
	t.Helper()

	validator, ok := provider.NewInterfaceResource().(resource.ResourceWithValidateConfig)
	if !ok {
		t.Fatal("expected the interface resource to validate configuration")
	}

	s := interfaceResourceSchema(t)
	req := resource.ValidateConfigRequest{
		Config: tfsdk.Config{Schema: s, Raw: interfaceResourceValue(t, s, values)},
	}
	resp := &resource.ValidateConfigResponse{}

	validator.ValidateConfig(context.Background(), req, resp)

	return resp.Diagnostics
}

func knownString(value string) tftypes.Value {
	return tftypes.NewValue(tftypes.String, value)
}

func unknownString() tftypes.Value {
	return tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
}

func TestInterfaceResourceValidateConfig_AcceptsValidAndUnknownValues(t *testing.T) {
	tests := map[string]map[string]tftypes.Value{
		"known static IPv4 settings": {
			"port":         knownString("ix1.30"),
			"ipv4_type":    knownString("staticv4"),
			"ipv4_address": knownString("192.0.2.1"),
			"ipv4_subnet":  knownString("24"),
		},
		"unknown address types and settings": {
			"port":         unknownString(),
			"ipv4_type":    unknownString(),
			"ipv4_address": unknownString(),
			"ipv4_subnet":  unknownString(),
			"ipv4_gateway": unknownString(),
			"ipv6_type":    unknownString(),
			"ipv6_address": unknownString(),
			"ipv6_subnet":  unknownString(),
			"ipv6_gateway": unknownString(),
		},
		"unknown address type with known settings": {
			"port":         knownString("ix1.30"),
			"ipv4_type":    unknownString(),
			"ipv4_address": knownString("192.0.2.1"),
			"ipv4_subnet":  knownString("24"),
		},
		"known static IPv4 type with unknown settings": {
			"port":         knownString("ix1.30"),
			"ipv4_type":    knownString("staticv4"),
			"ipv4_address": unknownString(),
			"ipv4_subnet":  unknownString(),
		},
		"known DHCP type with unknown static settings": {
			"port":         knownString("ix0"),
			"ipv4_type":    knownString("dhcp"),
			"ipv4_address": unknownString(),
			"ipv4_subnet":  unknownString(),
			"ipv4_gateway": unknownString(),
		},
	}

	for name, values := range tests {
		t.Run(name, func(t *testing.T) {
			diags := validateInterfaceConfig(t, values)

			if diags.HasError() {
				t.Fatalf("expected no errors, got %v", diags)
			}
		})
	}
}

func TestInterfaceResourceValidateConfig_RejectsInvalidKnownValues(t *testing.T) {
	tests := map[string]struct {
		values    map[string]tftypes.Value
		attribute string
	}{
		"IPv4 address with DHCP": {
			values: map[string]tftypes.Value{
				"port":         knownString("ix0"),
				"ipv4_type":    knownString("dhcp"),
				"ipv4_address": knownString("192.0.2.1"),
			},
			attribute: "ipv4_address",
		},
		"static IPv4 without an address": {
			values: map[string]tftypes.Value{
				"port":        knownString("ix1.30"),
				"ipv4_type":   knownString("staticv4"),
				"ipv4_subnet": knownString("24"),
			},
			attribute: "ipv4_address",
		},
		"IPv6 gateway without static IPv6": {
			values: map[string]tftypes.Value{
				"port":         knownString("ix1.30"),
				"ipv6_type":    knownString("none"),
				"ipv6_gateway": knownString("WAN_GW6"),
			},
			attribute: "ipv6_gateway",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			diags := validateInterfaceConfig(t, test.values)

			if diags.ErrorsCount() != 1 {
				t.Fatalf("expected 1 error, got %v", diags)
			}

			want := path.Root(test.attribute)
			got, ok := diags.Errors()[0].(diag.DiagnosticWithPath)

			if !ok || !got.Path().Equal(want) {
				t.Fatalf("expected an error for %s, got %v", want, diags)
			}
		})
	}
}

func TestInterfaceResourceUpdate_ApplyOnlyChangeSkipsPfSense(t *testing.T) {
	s := interfaceResourceSchema(t)
	values := map[string]tftypes.Value{
		"logical_name":  knownString("opt1"),
		"port":          knownString("ix1.30"),
		"description":   knownString("Droids"),
		"enabled":       tftypes.NewValue(tftypes.Bool, true),
		"ipv4_type":     knownString("staticv4"),
		"ipv4_address":  knownString("192.0.2.1"),
		"ipv4_subnet":   knownString("24"),
		"ipv6_type":     knownString("none"),
		"block_private": tftypes.NewValue(tftypes.Bool, false),
		"block_bogons":  tftypes.NewValue(tftypes.Bool, false),
		"apply":         tftypes.NewValue(tftypes.Bool, true),
	}
	state := interfaceResourceValue(t, s, values)

	values["apply"] = tftypes.NewValue(tftypes.Bool, false)
	plan := interfaceResourceValue(t, s, values)

	// The resource is not configured, so any pfSense call would panic on its nil client.
	req := resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: s, Raw: plan},
		State: tfsdk.State{Schema: s, Raw: state},
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(context.Background()), nil)},
	}

	provider.NewInterfaceResource().Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("expected no errors, got %v", resp.Diagnostics)
	}

	var apply types.Bool
	resp.Diagnostics.Append(resp.State.GetAttribute(context.Background(), path.Root("apply"), &apply)...)

	if apply.ValueBool() {
		t.Fatalf("expected apply to be false in state, got %v", apply)
	}

	if !resp.State.Raw.Equal(plan) {
		t.Fatalf("expected state to match the plan, got %v", resp.State.Raw)
	}
}

// fakePfSense serves just enough of the pfSense web UI for the client to log in and run PHP commands.
// It records every PHP command it receives.
func fakePfSense(t *testing.T) (*pfsense.Client, *[]string) {
	t.Helper()

	var (
		mu       sync.Mutex
		commands []string
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/diag_command.php" {
			if err := r.ParseForm(); err != nil {
				t.Errorf("unable to parse form: %v", err)
			}

			mu.Lock()
			commands = append(commands, r.PostForm.Get("txtPHPCommand"))
			mu.Unlock()
		}

		_, _ = w.Write([]byte(`<html><head><script>var csrfMagicName = "__csrf_magic"; var csrfMagicToken = "token";</script></head>` +
			`<body><pre>0</pre></body></html>`))
	}))
	t.Cleanup(server.Close)

	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("unable to parse server URL: %v", err)
	}

	client, err := pfsense.NewClient(context.Background(), &pfsense.Options{URL: serverURL, Password: "password"})
	if err != nil {
		t.Fatalf("unable to create client: %v", err)
	}

	return client, &commands
}

func TestInterfaceResourceUpdate_EnablingApplyAppliesPendingChanges(t *testing.T) {
	s := interfaceResourceSchema(t)
	values := map[string]tftypes.Value{
		"logical_name":  knownString("opt1"),
		"port":          knownString("ix1.30"),
		"description":   knownString("Droids"),
		"enabled":       tftypes.NewValue(tftypes.Bool, true),
		"ipv4_type":     knownString("staticv4"),
		"ipv4_address":  knownString("192.0.2.1"),
		"ipv4_subnet":   knownString("24"),
		"ipv6_type":     knownString("none"),
		"block_private": tftypes.NewValue(tftypes.Bool, false),
		"block_bogons":  tftypes.NewValue(tftypes.Bool, false),
		"apply":         tftypes.NewValue(tftypes.Bool, false),
	}
	state := interfaceResourceValue(t, s, values)

	values["apply"] = tftypes.NewValue(tftypes.Bool, true)
	plan := interfaceResourceValue(t, s, values)

	client, commands := fakePfSense(t)

	r, ok := provider.NewInterfaceResource().(resource.ResourceWithConfigure)
	if !ok {
		t.Fatal("expected the interface resource to accept configuration")
	}

	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: client}, &resource.ConfigureResponse{})

	req := resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: s, Raw: plan},
		State: tfsdk.State{Schema: s, Raw: state},
	}
	resp := &resource.UpdateResponse{
		State: tfsdk.State{Schema: s, Raw: tftypes.NewValue(s.Type().TerraformType(context.Background()), nil)},
	}

	r.Update(context.Background(), req, resp)

	if resp.Diagnostics.HasError() || resp.Diagnostics.WarningsCount() > 0 {
		t.Fatalf("expected no diagnostics, got %v", resp.Diagnostics)
	}

	if len(*commands) != 1 {
		t.Fatalf("expected exactly one PHP command (the apply), got %d: %q", len(*commands), *commands)
	}

	if !strings.Contains((*commands)[0], "interface_configure('opt1')") {
		t.Fatalf("expected the interface to be applied, got %q", (*commands)[0])
	}

	if !resp.State.Raw.Equal(plan) {
		t.Fatalf("expected state to match the plan, got %v", resp.State.Raw)
	}
}
