package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

// DHCPv4AddressPoolModel represents an additional DHCPv4 address pool on an interface.
type DHCPv4AddressPoolModel struct {
	Interface        types.String `tfsdk:"interface"`
	RangeFrom        types.String `tfsdk:"range_from"`
	RangeTo          types.String `tfsdk:"range_to"`
	Description      types.String `tfsdk:"description"`
	DNSServers       types.List   `tfsdk:"dns_servers"`
	Gateway          types.String `tfsdk:"gateway"`
	DomainName       types.String `tfsdk:"domain_name"`
	DomainSearchList types.List   `tfsdk:"domain_search_list"`
	WINSServers      types.List   `tfsdk:"wins_servers"`
	NTPServers       types.List   `tfsdk:"ntp_servers"`
	TFTPServer       types.String `tfsdk:"tftp_server"`
	LDAPServer       types.String `tfsdk:"ldap_server"`
	MACAllow         types.String `tfsdk:"mac_allow"`
	MACDeny          types.String `tfsdk:"mac_deny"`
	DenyUnknown      types.Bool   `tfsdk:"deny_unknown"`
	KeaCustomConfig  types.String `tfsdk:"kea_custom_configuration"`
}

func (DHCPv4AddressPoolModel) descriptions() map[string]attrDescription {
	return map[string]attrDescription{
		"interface": {
			Description: "Network interface (pfSense logical name, e.g. lan or optN) whose DHCP server owns the pool.",
		},
		"range_from": {
			Description: "Start of the pool's address range. Identifies the pool on its interface.",
		},
		"range_to": {
			Description: "End of the pool's address range.",
		},
		"description": {
			Description: "Description of the pool.",
		},
		"dns_servers": {
			Description: fmt.Sprintf("DNS servers provided to clients leasing from this pool (up to %d).", pfsense.DHCPv4AddressPoolMaxDNSServers),
		},
		"gateway": {
			Description: "Gateway IPv4 address provided to clients leasing from this pool.",
		},
		"domain_name": {
			Description: "Domain name provided to clients leasing from this pool.",
		},
		"domain_search_list": {
			Description: "DNS search domains provided to clients leasing from this pool.",
		},
		"wins_servers": {
			Description: fmt.Sprintf("WINS servers provided to clients leasing from this pool (up to %d).", pfsense.DHCPv4AddressPoolMaxWINSServers),
		},
		"ntp_servers": {
			Description: fmt.Sprintf("NTP servers provided to clients leasing from this pool (up to %d).", pfsense.DHCPv4AddressPoolMaxNTPServers),
		},
		"tftp_server": {
			Description: "TFTP server hostname or IP address provided to clients leasing from this pool.",
		},
		"ldap_server": {
			Description: "LDAP server URI provided to clients leasing from this pool.",
		},
		"mac_allow": {
			Description: "Comma-separated list of partial MAC addresses allowed to lease from this pool.",
		},
		"mac_deny": {
			Description: "Comma-separated list of partial MAC addresses denied from this pool.",
		},
		"deny_unknown": {
			Description: "Deny leases from this pool to clients without a static mapping.",
		},
		"kea_custom_configuration": {
			Description: "Kea DHCP custom configuration (valid JSON) merged into this pool's scope. Only used when the global DHCP backend is 'kea'.",
		},
	}
}

func (DHCPv4AddressPoolModel) AttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"interface":                types.StringType,
		"range_from":               types.StringType,
		"range_to":                 types.StringType,
		"description":              types.StringType,
		"dns_servers":              types.ListType{ElemType: types.StringType},
		"gateway":                  types.StringType,
		"domain_name":              types.StringType,
		"domain_search_list":       types.ListType{ElemType: types.StringType},
		"wins_servers":             types.ListType{ElemType: types.StringType},
		"ntp_servers":              types.ListType{ElemType: types.StringType},
		"tftp_server":              types.StringType,
		"ldap_server":              types.StringType,
		"mac_allow":                types.StringType,
		"mac_deny":                 types.StringType,
		"deny_unknown":             types.BoolType,
		"kea_custom_configuration": types.StringType,
	}
}

func optionalStringValue(value string) types.String {
	if value == "" {
		return types.StringNull()
	}

	return types.StringValue(value)
}

func optionalStringListValue(ctx context.Context, values []string, diags *diag.Diagnostics) types.List {
	if len(values) == 0 {
		return types.ListNull(types.StringType)
	}

	list, d := types.ListValueFrom(ctx, types.StringType, values)
	diags.Append(d...)

	return list
}

func (m *DHCPv4AddressPoolModel) Set(ctx context.Context, pool pfsense.DHCPv4AddressPool) diag.Diagnostics {
	var diags diag.Diagnostics

	m.Interface = types.StringValue(pool.Interface)
	m.RangeFrom = optionalStringValue(pool.StringifyRangeFrom())
	m.RangeTo = optionalStringValue(pool.StringifyRangeTo())
	m.Description = optionalStringValue(pool.Description)
	m.DNSServers = optionalStringListValue(ctx, pool.StringifyDNSServers(), &diags)
	m.Gateway = optionalStringValue(pool.StringifyGateway())
	m.DomainName = optionalStringValue(pool.DomainName)
	m.DomainSearchList = optionalStringListValue(ctx, pool.DomainSearchList, &diags)
	m.WINSServers = optionalStringListValue(ctx, pool.StringifyWINSServers(), &diags)
	m.NTPServers = optionalStringListValue(ctx, pool.StringifyNTPServers(), &diags)
	m.TFTPServer = optionalStringValue(pool.TFTPServer)
	m.LDAPServer = optionalStringValue(pool.LDAPServer)
	m.MACAllow = optionalStringValue(pool.MACAllow)
	m.MACDeny = optionalStringValue(pool.MACDeny)
	m.DenyUnknown = types.BoolValue(pool.DenyUnknown)
	m.KeaCustomConfig = optionalStringValue(pool.KeaCustomConfig)

	return diags
}

func (m DHCPv4AddressPoolModel) Value(ctx context.Context, pool *pfsense.DHCPv4AddressPool) diag.Diagnostics {
	var diags diag.Diagnostics

	setString := func(attribute string, value types.String, set func(string) error) {
		if value.IsNull() || value.IsUnknown() {
			return
		}

		addPathError(&diags, path.Root(attribute), fmt.Sprintf("%s cannot be parsed", attribute), set(value.ValueString()))
	}

	setList := func(attribute string, value types.List, set func([]string) error) {
		if value.IsNull() || value.IsUnknown() {
			return
		}

		var elements []string
		diags.Append(value.ElementsAs(ctx, &elements, false)...)
		addPathError(&diags, path.Root(attribute), fmt.Sprintf("%s cannot be parsed", attribute), set(elements))
	}

	setString("interface", m.Interface, pool.SetInterface)
	setString("range_from", m.RangeFrom, pool.SetRangeFrom)
	setString("range_to", m.RangeTo, pool.SetRangeTo)
	setString("description", m.Description, pool.SetDescription)
	setList("dns_servers", m.DNSServers, pool.SetDNSServers)
	setString("gateway", m.Gateway, pool.SetGateway)
	setString("domain_name", m.DomainName, pool.SetDomainName)
	setList("domain_search_list", m.DomainSearchList, pool.SetDomainSearchList)
	setList("wins_servers", m.WINSServers, pool.SetWINSServers)
	setList("ntp_servers", m.NTPServers, pool.SetNTPServers)
	setString("tftp_server", m.TFTPServer, pool.SetTFTPServer)
	setString("ldap_server", m.LDAPServer, pool.SetLDAPServer)
	setString("mac_allow", m.MACAllow, pool.SetMACAllow)
	setString("mac_deny", m.MACDeny, pool.SetMACDeny)
	setString("kea_custom_configuration", m.KeaCustomConfig, pool.SetKeaCustomConfig)

	addPathError(&diags, path.Root("deny_unknown"), "deny_unknown cannot be parsed", pool.SetDenyUnknown(m.DenyUnknown.ValueBool()))

	return diags
}
