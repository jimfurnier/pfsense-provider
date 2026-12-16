package provider_test

// Unit tests for the pfsense_lagg schema. They run without a pfSense connection.

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/defaults"
	"github.com/marshallford/terraform-provider-pfsense/internal/provider"
)

func TestLaggResourceSchema_ApplyDefaultsToTrue(t *testing.T) {
	resp := &resource.SchemaResponse{}
	provider.NewLaggResource().Schema(context.Background(), resource.SchemaRequest{}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected schema diagnostics: %v", resp.Diagnostics)
	}

	apply, ok := resp.Schema.Attributes["apply"].(schema.BoolAttribute)
	if !ok || apply.Default == nil {
		t.Fatal("expected apply to be a bool attribute with a default")
	}

	defaultResp := &defaults.BoolResponse{}
	apply.Default.DefaultBool(context.Background(), defaults.BoolRequest{}, defaultResp)

	if !defaultResp.PlanValue.ValueBool() {
		t.Fatalf("expected apply to default to true, got %v", defaultResp.PlanValue)
	}
}
