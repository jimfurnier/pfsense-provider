package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ datasource.DataSource              = (*IPsecMobileKeyDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*IPsecMobileKeyDataSource)(nil)
	_ datasource.DataSource              = (*IPsecMobileKeysDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*IPsecMobileKeysDataSource)(nil)
)

func ipsecMobileKeyDataSourceAttributes(identRequired bool) map[string]schema.Attribute {
	descriptions := IPsecMobileKeyModel{}.descriptions()
	attributes := map[string]schema.Attribute{}

	for name := range (IPsecMobileKeyModel{}).AttrTypes() {
		attributes[name] = schema.StringAttribute{
			Description: descriptions[name].Description,
			Computed:    true,
			Sensitive:   name == "psk",
		}
	}

	if identRequired {
		attributes["ident"] = schema.StringAttribute{Description: descriptions["ident"].Description, Required: true}
	}

	return attributes
}

// Single key, looked up by identifier.

func NewIPsecMobileKeyDataSource() datasource.DataSource { //nolint:ireturn
	return &IPsecMobileKeyDataSource{}
}

type IPsecMobileKeyDataSource struct {
	client *pfsense.Client
}

func (d *IPsecMobileKeyDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_ipsec_mobile_key", req.ProviderTypeName)
}

func (d *IPsecMobileKeyDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Retrieves an IPsec mobile client pre-shared key or EAP secret by identifier.",
		Attributes:  ipsecMobileKeyDataSourceAttributes(true),
	}
}

func (d *IPsecMobileKeyDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	client, ok := configureDataSourceClient(req, resp)
	if !ok {
		return
	}

	d.client = client
}

func (d *IPsecMobileKeyDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data IPsecMobileKeyModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	k, err := d.client.GetIPsecMobileKey(ctx, data.Ident.ValueString())
	if addError(&resp.Diagnostics, "Unable to get IPsec mobile key", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *k)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// All keys.

type IPsecMobileKeysModel struct {
	Keys types.List `tfsdk:"keys"`
}

func (m *IPsecMobileKeysModel) Set(ctx context.Context, keys pfsense.IPsecMobileKeys) diag.Diagnostics {
	var diags diag.Diagnostics

	keyModels := []IPsecMobileKeyModel{}
	for _, k := range keys {
		var keyModel IPsecMobileKeyModel
		diags.Append(keyModel.Set(ctx, k)...)
		keyModels = append(keyModels, keyModel)
	}

	keysValue, newDiags := types.ListValueFrom(ctx, types.ObjectType{AttrTypes: IPsecMobileKeyModel{}.AttrTypes()}, keyModels)
	diags.Append(newDiags...)
	m.Keys = keysValue

	return diags
}

func NewIPsecMobileKeysDataSource() datasource.DataSource { //nolint:ireturn
	return &IPsecMobileKeysDataSource{}
}

type IPsecMobileKeysDataSource struct {
	client *pfsense.Client
}

func (d *IPsecMobileKeysDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_ipsec_mobile_keys", req.ProviderTypeName)
}

func (d *IPsecMobileKeysDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Retrieves all IPsec mobile client pre-shared keys and EAP secrets.",
		Attributes: map[string]schema.Attribute{
			"keys": schema.ListNestedAttribute{
				Description:  "List of IPsec mobile keys.",
				Computed:     true,
				NestedObject: schema.NestedAttributeObject{Attributes: ipsecMobileKeyDataSourceAttributes(false)},
			},
		},
	}
}

func (d *IPsecMobileKeysDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	client, ok := configureDataSourceClient(req, resp)
	if !ok {
		return
	}

	d.client = client
}

func (d *IPsecMobileKeysDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data IPsecMobileKeysModel

	keys, err := d.client.GetIPsecMobileKeys(ctx)
	if addError(&resp.Diagnostics, "Unable to get IPsec mobile keys", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *keys)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
