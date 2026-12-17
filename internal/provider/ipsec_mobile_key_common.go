package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

type IPsecMobileKeyModel struct {
	Ident       types.String `tfsdk:"ident"`
	Type        types.String `tfsdk:"type"`
	PSK         types.String `tfsdk:"psk"`
	IdentType   types.String `tfsdk:"ident_type"`
	PoolAddress types.String `tfsdk:"pool_address"`
	PoolNetbits types.String `tfsdk:"pool_netbits"`
	DNSAddress  types.String `tfsdk:"dns_address"`
}

func (IPsecMobileKeyModel) descriptions() map[string]attrDescription {
	return map[string]attrDescription{
		"ident":        {Description: "Unique identifier of the key (letters, digits, '@', '.', '-'); for EAP, the user name."},
		"type":         {Description: "Key type: 'PSK' or 'EAP'."},
		"psk":          {Description: "Pre-shared key or EAP secret. Required to create a key; when omitted, the existing value is kept."},
		"ident_type":   {Description: "Identifier type: 'none', 'email', 'fqdn', 'userfqdn', 'keyid', or 'asn1dn'. Defaults to 'none'."},
		"pool_address": {Description: "Per-user virtual address pool network. '' uses the mobile client pool."},
		"pool_netbits": {Description: "Per-user virtual address pool prefix length."},
		"dns_address":  {Description: "Per-user DNS server. '' uses the mobile client DNS servers."},
	}
}

func (IPsecMobileKeyModel) AttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"ident":        types.StringType,
		"type":         types.StringType,
		"psk":          types.StringType,
		"ident_type":   types.StringType,
		"pool_address": types.StringType,
		"pool_netbits": types.StringType,
		"dns_address":  types.StringType,
	}
}

func (m *IPsecMobileKeyModel) Set(_ context.Context, k pfsense.IPsecMobileKey) diag.Diagnostics {
	var diags diag.Diagnostics

	m.Ident = types.StringValue(k.Ident)
	m.Type = types.StringValue(k.Type)
	m.PSK = types.StringValue(k.PSK)
	m.IdentType = types.StringValue(k.IdentType)
	m.PoolAddress = types.StringValue(k.PoolAddress)
	m.PoolNetbits = types.StringValue(k.PoolNetbits)
	m.DNSAddress = types.StringValue(k.DNSAddress)

	return diags
}

func (m IPsecMobileKeyModel) Value(_ context.Context, k *pfsense.IPsecMobileKey) diag.Diagnostics {
	var diags diag.Diagnostics

	k.Ident = m.Ident.ValueString()
	k.Type = m.Type.ValueString()
	k.PSK = m.PSK.ValueString()
	k.IdentType = m.IdentType.ValueString()
	k.PoolAddress = m.PoolAddress.ValueString()
	k.PoolNetbits = m.PoolNetbits.ValueString()
	k.DNSAddress = m.DNSAddress.ValueString()

	return diags
}
