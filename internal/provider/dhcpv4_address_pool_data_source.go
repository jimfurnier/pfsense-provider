package provider

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ datasource.DataSource              = (*DHCPv4AddressPoolDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*DHCPv4AddressPoolDataSource)(nil)
)

func NewDHCPv4AddressPoolDataSource() datasource.DataSource { //nolint:ireturn
	return &DHCPv4AddressPoolDataSource{}
}

type DHCPv4AddressPoolDataSource struct {
	client *pfsense.Client
}

func (d *DHCPv4AddressPoolDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_dhcpv4_address_pool", req.ProviderTypeName)
}

func (d *DHCPv4AddressPoolDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	descriptions := DHCPv4AddressPoolModel{}.descriptions()
	computedString := func(name string) schema.StringAttribute {
		return schema.StringAttribute{Description: descriptions[name].Description, Computed: true}
	}
	computedList := func(name string) schema.ListAttribute {
		return schema.ListAttribute{Description: descriptions[name].Description, Computed: true, ElementType: types.StringType}
	}

	resp.Schema = schema.Schema{
		Description:         "Retrieves an additional DHCPv4 address pool by interface and range start.",
		MarkdownDescription: "Retrieves an additional DHCPv4 [address pool](https://docs.netgate.com/pfsense/en/latest/services/dhcp/ipv4.html) by interface and range start.",
		Attributes: map[string]schema.Attribute{
			"interface": schema.StringAttribute{
				Description: descriptions["interface"].Description,
				Required:    true,
				Validators:  []validator.String{stringIsInterface()},
			},
			"range_from": schema.StringAttribute{
				Description: descriptions["range_from"].Description,
				Required:    true,
				Validators:  []validator.String{stringIsIPAddress("IPv4")},
			},
			"range_to":                 computedString("range_to"),
			"description":              computedString("description"),
			"dns_servers":              computedList("dns_servers"),
			"gateway":                  computedString("gateway"),
			"domain_name":              computedString("domain_name"),
			"domain_search_list":       computedList("domain_search_list"),
			"wins_servers":             computedList("wins_servers"),
			"ntp_servers":              computedList("ntp_servers"),
			"tftp_server":              computedString("tftp_server"),
			"ldap_server":              computedString("ldap_server"),
			"mac_allow":                computedString("mac_allow"),
			"mac_deny":                 computedString("mac_deny"),
			"deny_unknown":             schema.BoolAttribute{Description: descriptions["deny_unknown"].Description, Computed: true},
			"kea_custom_configuration": computedString("kea_custom_configuration"),
		},
	}
}

func (d *DHCPv4AddressPoolDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	client, ok := configureDataSourceClient(req, resp)
	if !ok {
		return
	}

	d.client = client
}

func (d *DHCPv4AddressPoolDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data DHCPv4AddressPoolModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	rangeFrom, err := netip.ParseAddr(data.RangeFrom.ValueString())
	if addError(&resp.Diagnostics, "Range from cannot be parsed", err) {
		return
	}

	pool, err := d.client.GetDHCPv4AddressPool(ctx, data.Interface.ValueString(), rangeFrom)
	if addError(&resp.Diagnostics, "Unable to get DHCPv4 address pool", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *pool)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
