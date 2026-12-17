package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ datasource.DataSource              = (*IPsecMobileClientDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*IPsecMobileClientDataSource)(nil)
)

func NewIPsecMobileClientDataSource() datasource.DataSource { //nolint:ireturn
	return &IPsecMobileClientDataSource{}
}

type IPsecMobileClientDataSource struct {
	client *pfsense.Client
}

func (d *IPsecMobileClientDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_ipsec_mobile_client", req.ProviderTypeName)
}

func (d *IPsecMobileClientDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	descriptions := IPsecMobileClientModel{}.descriptions()
	attributes := map[string]schema.Attribute{}

	for name, attrType := range (IPsecMobileClientModel{}).AttrTypes() {
		switch attrType {
		case types.BoolType:
			attributes[name] = schema.BoolAttribute{Description: descriptions[name].Description, Computed: true}
		case types.StringType:
			attributes[name] = schema.StringAttribute{Description: descriptions[name].Description, Computed: true}
		default:
			attributes[name] = schema.ListAttribute{Description: descriptions[name].Description, ElementType: types.StringType, Computed: true}
		}
	}

	resp.Schema = schema.Schema{
		Description:         "Retrieves the IPsec Mobile Clients settings.",
		MarkdownDescription: "Retrieves the [IPsec Mobile Clients](https://docs.netgate.com/pfsense/en/latest/vpn/ipsec/configure-mobile.html) settings.",
		Attributes:          attributes,
	}
}

func (d *IPsecMobileClientDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	client, ok := configureDataSourceClient(req, resp)
	if !ok {
		return
	}

	d.client = client
}

func (d *IPsecMobileClientDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data IPsecMobileClientModel

	c, err := d.client.GetIPsecMobileClient(ctx)
	if addError(&resp.Diagnostics, "Unable to get IPsec mobile client settings", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *c)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
