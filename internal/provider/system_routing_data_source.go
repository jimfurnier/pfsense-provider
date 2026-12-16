package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"

	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ datasource.DataSource              = (*SystemRoutingDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*SystemRoutingDataSource)(nil)
)

type SystemRoutingDataSourceModel struct {
	SystemRoutingModel
}

func NewSystemRoutingDataSource() datasource.DataSource { //nolint:ireturn
	return &SystemRoutingDataSource{}
}

type SystemRoutingDataSource struct {
	client *pfsense.Client
}

func (d *SystemRoutingDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_system_routing", req.ProviderTypeName)
}

func (d *SystemRoutingDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	descriptions := SystemRoutingModel{}.descriptions()

	resp.Schema = schema.Schema{
		Description:         "Retrieves the system routing settings, including the default IPv4 and IPv6 gateways.",
		MarkdownDescription: "Retrieves the [system routing](https://docs.netgate.com/pfsense/en/latest/routing/gateway-configure.html) settings, including the default IPv4 and IPv6 gateways.",
		Attributes: map[string]schema.Attribute{
			"default_gateway_ipv4": schema.StringAttribute{
				Description:         descriptions["default_gateway_ipv4"].Description,
				MarkdownDescription: descriptions["default_gateway_ipv4"].MarkdownDescription,
				Computed:            true,
			},
			"default_gateway_ipv6": schema.StringAttribute{
				Description:         descriptions["default_gateway_ipv6"].Description,
				MarkdownDescription: descriptions["default_gateway_ipv6"].MarkdownDescription,
				Computed:            true,
			},
		},
	}
}

func (d *SystemRoutingDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	client, ok := configureDataSourceClient(req, resp)
	if !ok {
		return
	}

	d.client = client
}

func (d *SystemRoutingDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data SystemRoutingDataSourceModel

	routing, err := d.client.GetSystemRouting(ctx)
	if addError(&resp.Diagnostics, "Unable to get system routing settings", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *routing)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
