package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

// SystemRoutingModel represents the Terraform model for system routing settings.
type SystemRoutingModel struct {
	DefaultGatewayIPv4 types.String `tfsdk:"default_gateway_ipv4"`
	DefaultGatewayIPv6 types.String `tfsdk:"default_gateway_ipv6"`
}

func (SystemRoutingModel) descriptions() map[string]attrDescription {
	keywords := pfsense.SystemRouting{}.DefaultGatewayKeywords()

	return map[string]attrDescription{
		"default_gateway_ipv4": {
			Description:         fmt.Sprintf("Default IPv4 gateway. Use the name of an IPv4 gateway or gateway group, or one of %s.", wrapElementsJoin(keywords, "'")),
			MarkdownDescription: fmt.Sprintf("Default IPv4 gateway. Use the name of an IPv4 gateway or gateway group, or one of %s.", wrapElementsJoin(keywords, "`")),
		},
		"default_gateway_ipv6": {
			Description:         fmt.Sprintf("Default IPv6 gateway. Use the name of an IPv6 gateway or gateway group, or one of %s.", wrapElementsJoin(keywords, "'")),
			MarkdownDescription: fmt.Sprintf("Default IPv6 gateway. Use the name of an IPv6 gateway or gateway group, or one of %s.", wrapElementsJoin(keywords, "`")),
		},
	}
}

func (m *SystemRoutingModel) Set(_ context.Context, routing pfsense.SystemRouting) diag.Diagnostics {
	var diags diag.Diagnostics

	m.DefaultGatewayIPv4 = types.StringValue(routing.DefaultGatewayIPv4)
	m.DefaultGatewayIPv6 = types.StringValue(routing.DefaultGatewayIPv6)

	return diags
}

func (m SystemRoutingModel) Value(_ context.Context, routing *pfsense.SystemRouting) diag.Diagnostics {
	var diags diag.Diagnostics

	addPathError(
		&diags,
		path.Root("default_gateway_ipv4"),
		"Default gateway IPv4 cannot be parsed",
		routing.SetDefaultGatewayIPv4(m.DefaultGatewayIPv4.ValueString()),
	)

	addPathError(
		&diags,
		path.Root("default_gateway_ipv6"),
		"Default gateway IPv6 cannot be parsed",
		routing.SetDefaultGatewayIPv6(m.DefaultGatewayIPv6.ValueString()),
	)

	return diags
}
