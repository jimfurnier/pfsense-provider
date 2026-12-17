package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

type IPsecMobileClientModel struct {
	Enable                  types.Bool   `tfsdk:"enable"`
	UserSource              types.List   `tfsdk:"user_source"`
	GroupSource             types.Bool   `tfsdk:"group_source"`
	AuthGroups              types.List   `tfsdk:"auth_groups"`
	RadiusAccounting        types.Bool   `tfsdk:"radius_accounting"`
	RadiusIPPriority        types.Bool   `tfsdk:"radius_ip_priority"`
	PoolAddress             types.String `tfsdk:"pool_address"`
	PoolNetbits             types.String `tfsdk:"pool_netbits"`
	PoolAddressV6           types.String `tfsdk:"pool_address_v6"`
	PoolNetbitsV6           types.String `tfsdk:"pool_netbits_v6"`
	RadiusRetransmitBase    types.String `tfsdk:"radius_retransmit_base"`
	RadiusRetransmitTimeout types.String `tfsdk:"radius_retransmit_timeout"`
	RadiusRetransmitTries   types.String `tfsdk:"radius_retransmit_tries"`
	RadiusSockets           types.String `tfsdk:"radius_sockets"`
	NetList                 types.Bool   `tfsdk:"net_list"`
	SavePasswd              types.Bool   `tfsdk:"save_passwd"`
	DNSDomain               types.String `tfsdk:"dns_domain"`
	DNSSplit                types.String `tfsdk:"dns_split"`
	DNSServer1              types.String `tfsdk:"dns_server1"`
	DNSServer2              types.String `tfsdk:"dns_server2"`
	DNSServer3              types.String `tfsdk:"dns_server3"`
	DNSServer4              types.String `tfsdk:"dns_server4"`
	WINSServer1             types.String `tfsdk:"wins_server1"`
	WINSServer2             types.String `tfsdk:"wins_server2"`
	PFSGroup                types.String `tfsdk:"pfs_group"`
	LoginBanner             types.String `tfsdk:"login_banner"`
}

// ipsecMobileClientStringAttributes lists the string settings; an empty value
// disables the setting (its checkbox in the webConfigurator).
var ipsecMobileClientStringAttributes = []string{
	"pool_address", "pool_netbits", "pool_address_v6", "pool_netbits_v6",
	"radius_retransmit_base", "radius_retransmit_timeout", "radius_retransmit_tries", "radius_sockets",
	"dns_domain", "dns_split", "dns_server1", "dns_server2", "dns_server3", "dns_server4",
	"wins_server1", "wins_server2", "pfs_group", "login_banner",
}

var ipsecMobileClientBoolAttributes = []string{
	"enable", "group_source", "radius_accounting", "radius_ip_priority", "net_list", "save_passwd",
}

func (IPsecMobileClientModel) descriptions() map[string]attrDescription {
	return map[string]attrDescription{
		"enable":                    {Description: "Enable IPsec Mobile Client support. Defaults to 'false'."},
		"user_source":               {Description: "User authentication sources (authentication server names, e.g. 'Local Database')."},
		"group_source":              {Description: "Use the system group (auth_groups) for group authentication. Defaults to 'false'."},
		"auth_groups":               {Description: "Groups allowed to connect when group_source is enabled."},
		"radius_accounting":         {Description: "Enable RADIUS accounting. Defaults to 'false'."},
		"radius_ip_priority":        {Description: "Prefer the IP address assigned by RADIUS. Defaults to 'false'."},
		"pool_address":              {Description: "Virtual IPv4 address pool network. '' disables the pool."},
		"pool_netbits":              {Description: "Virtual IPv4 address pool prefix length."},
		"pool_address_v6":           {Description: "Virtual IPv6 address pool network. '' disables the pool."},
		"pool_netbits_v6":           {Description: "Virtual IPv6 address pool prefix length."},
		"radius_retransmit_base":    {Description: "RADIUS retransmission base. Any RADIUS advanced value enables the advanced parameters."},
		"radius_retransmit_timeout": {Description: "RADIUS retransmission timeout."},
		"radius_retransmit_tries":   {Description: "RADIUS retransmission tries."},
		"radius_sockets":            {Description: "Number of RADIUS sockets."},
		"net_list":                  {Description: "Provide a list of accessible networks to clients. Defaults to 'false'."},
		"save_passwd":               {Description: "Allow clients to save Xauth passwords (Cisco VPN client only). Defaults to 'false'."},
		"dns_domain":                {Description: "Default domain provided to clients. '' disables it."},
		"dns_split":                 {Description: "Space-separated split DNS domains. '' disables split DNS."},
		"dns_server1":               {Description: "DNS server 1 provided to clients. Any DNS server enables the DNS server list."},
		"dns_server2":               {Description: "DNS server 2 provided to clients."},
		"dns_server3":               {Description: "DNS server 3 provided to clients."},
		"dns_server4":               {Description: "DNS server 4 provided to clients."},
		"wins_server1":              {Description: "WINS server 1 provided to clients. Any WINS server enables the WINS server list."},
		"wins_server2":              {Description: "WINS server 2 provided to clients."},
		"pfs_group":                 {Description: "Phase 2 PFS group provided to clients (Cisco VPN client only). '' disables it."},
		"login_banner":              {Description: "Login banner shown to clients (Cisco VPN client only). '' disables it."},
	}
}

func (IPsecMobileClientModel) AttrTypes() map[string]attr.Type {
	attrTypes := map[string]attr.Type{
		"user_source": types.ListType{ElemType: types.StringType},
		"auth_groups": types.ListType{ElemType: types.StringType},
	}

	for _, name := range ipsecMobileClientStringAttributes {
		attrTypes[name] = types.StringType
	}

	for _, name := range ipsecMobileClientBoolAttributes {
		attrTypes[name] = types.BoolType
	}

	return attrTypes
}

func (m *IPsecMobileClientModel) Set(ctx context.Context, c pfsense.IPsecMobileClient) diag.Diagnostics {
	var diags diag.Diagnostics

	m.Enable = types.BoolValue(c.Enable)
	m.GroupSource = types.BoolValue(c.GroupSource)
	m.RadiusAccounting = types.BoolValue(c.RadiusAccounting)
	m.RadiusIPPriority = types.BoolValue(c.RadiusIPPriority)
	m.NetList = types.BoolValue(c.NetList)
	m.SavePasswd = types.BoolValue(c.SavePasswd)

	userSource, newDiags := types.ListValueFrom(ctx, types.StringType, c.UserSource)
	diags.Append(newDiags...)
	m.UserSource = userSource

	authGroups, newDiags := types.ListValueFrom(ctx, types.StringType, c.AuthGroups)
	diags.Append(newDiags...)
	m.AuthGroups = authGroups

	m.PoolAddress = types.StringValue(c.PoolAddress)
	m.PoolNetbits = types.StringValue(c.PoolNetbits)
	m.PoolAddressV6 = types.StringValue(c.PoolAddressV6)
	m.PoolNetbitsV6 = types.StringValue(c.PoolNetbitsV6)
	m.RadiusRetransmitBase = types.StringValue(c.RadiusRetransmitBase)
	m.RadiusRetransmitTimeout = types.StringValue(c.RadiusRetransmitTimeout)
	m.RadiusRetransmitTries = types.StringValue(c.RadiusRetransmitTries)
	m.RadiusSockets = types.StringValue(c.RadiusSockets)
	m.DNSDomain = types.StringValue(c.DNSDomain)
	m.DNSSplit = types.StringValue(c.DNSSplit)
	m.DNSServer1 = types.StringValue(c.DNSServer1)
	m.DNSServer2 = types.StringValue(c.DNSServer2)
	m.DNSServer3 = types.StringValue(c.DNSServer3)
	m.DNSServer4 = types.StringValue(c.DNSServer4)
	m.WINSServer1 = types.StringValue(c.WINSServer1)
	m.WINSServer2 = types.StringValue(c.WINSServer2)
	m.PFSGroup = types.StringValue(c.PFSGroup)
	m.LoginBanner = types.StringValue(c.LoginBanner)

	return diags
}

func (m IPsecMobileClientModel) Value(ctx context.Context, c *pfsense.IPsecMobileClient) diag.Diagnostics {
	var diags diag.Diagnostics

	c.Enable = m.Enable.ValueBool()
	c.GroupSource = m.GroupSource.ValueBool()
	c.RadiusAccounting = m.RadiusAccounting.ValueBool()
	c.RadiusIPPriority = m.RadiusIPPriority.ValueBool()
	c.NetList = m.NetList.ValueBool()
	c.SavePasswd = m.SavePasswd.ValueBool()

	c.UserSource = []string{}
	if !m.UserSource.IsNull() && !m.UserSource.IsUnknown() {
		diags.Append(m.UserSource.ElementsAs(ctx, &c.UserSource, false)...)
	}

	c.AuthGroups = []string{}
	if !m.AuthGroups.IsNull() && !m.AuthGroups.IsUnknown() {
		diags.Append(m.AuthGroups.ElementsAs(ctx, &c.AuthGroups, false)...)
	}

	c.PoolAddress = m.PoolAddress.ValueString()
	c.PoolNetbits = m.PoolNetbits.ValueString()
	c.PoolAddressV6 = m.PoolAddressV6.ValueString()
	c.PoolNetbitsV6 = m.PoolNetbitsV6.ValueString()
	c.RadiusRetransmitBase = m.RadiusRetransmitBase.ValueString()
	c.RadiusRetransmitTimeout = m.RadiusRetransmitTimeout.ValueString()
	c.RadiusRetransmitTries = m.RadiusRetransmitTries.ValueString()
	c.RadiusSockets = m.RadiusSockets.ValueString()
	c.DNSDomain = m.DNSDomain.ValueString()
	c.DNSSplit = m.DNSSplit.ValueString()
	c.DNSServer1 = m.DNSServer1.ValueString()
	c.DNSServer2 = m.DNSServer2.ValueString()
	c.DNSServer3 = m.DNSServer3.ValueString()
	c.DNSServer4 = m.DNSServer4.ValueString()
	c.WINSServer1 = m.WINSServer1.ValueString()
	c.WINSServer2 = m.WINSServer2.ValueString()
	c.PFSGroup = m.PFSGroup.ValueString()
	c.LoginBanner = m.LoginBanner.ValueString()

	return diags
}
