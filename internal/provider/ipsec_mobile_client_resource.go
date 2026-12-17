package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ resource.Resource                = (*IPsecMobileClientResource)(nil)
	_ resource.ResourceWithConfigure   = (*IPsecMobileClientResource)(nil)
	_ resource.ResourceWithImportState = (*IPsecMobileClientResource)(nil)
)

type IPsecMobileClientResourceModel struct {
	IPsecMobileClientModel
	Apply types.Bool `tfsdk:"apply"`
}

func NewIPsecMobileClientResource() resource.Resource { //nolint:ireturn
	return &IPsecMobileClientResource{}
}

type IPsecMobileClientResource struct {
	client *pfsense.Client
}

func (r *IPsecMobileClientResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_ipsec_mobile_client", req.ProviderTypeName)
}

func ipsecMobileClientResourceAttributes() map[string]schema.Attribute {
	descriptions := IPsecMobileClientModel{}.descriptions()
	emptyList := types.ListValueMust(types.StringType, []attr.Value{})

	attributes := map[string]schema.Attribute{
		"user_source": schema.ListAttribute{
			Description: descriptions["user_source"].Description,
			ElementType: types.StringType,
			Required:    true,
			Validators:  []validator.List{listvalidator.SizeAtLeast(1)},
		},
		"auth_groups": schema.ListAttribute{
			Description: descriptions["auth_groups"].Description,
			ElementType: types.StringType,
			Computed:    true,
			Optional:    true,
			Default:     listdefault.StaticValue(emptyList),
		},
		"apply": schema.BoolAttribute{
			Description:         applyDescription,
			MarkdownDescription: applyMarkdownDescription,
			Computed:            true,
			Optional:            true,
			Default:             booldefault.StaticBool(defaultApply),
		},
	}

	for _, name := range ipsecMobileClientBoolAttributes {
		attributes[name] = schema.BoolAttribute{
			Description: descriptions[name].Description,
			Computed:    true,
			Optional:    true,
			Default:     booldefault.StaticBool(false),
		}
	}

	for _, name := range ipsecMobileClientStringAttributes {
		attributes[name] = schema.StringAttribute{
			Description: descriptions[name].Description,
			Computed:    true,
			Optional:    true,
			Default:     stringdefault.StaticString(""),
		}
	}

	return attributes
}

func (r *IPsecMobileClientResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "IPsec Mobile Clients settings. This is a singleton resource — only one instance can exist per pfSense installation. Destroying it disables mobile clients and clears the settings.",
		MarkdownDescription: "[IPsec Mobile Clients](https://docs.netgate.com/pfsense/en/latest/vpn/ipsec/configure-mobile.html) settings. This is a **singleton** resource — only one instance can exist per pfSense installation. Destroying it disables mobile clients and clears the settings.",
		Attributes:          ipsecMobileClientResourceAttributes(),
	}
}

func (r *IPsecMobileClientResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	client, ok := configureResourceClient(req, resp)
	if !ok {
		return
	}

	r.client = client
}

func (r *IPsecMobileClientResource) save(ctx context.Context, data *IPsecMobileClientResourceModel, action string, diags *diag.Diagnostics) {
	var cReq pfsense.IPsecMobileClient
	diags.Append(data.Value(ctx, &cReq)...)

	if diags.HasError() {
		return
	}

	c, err := r.client.UpdateIPsecMobileClient(ctx, cReq)
	if addError(diags, fmt.Sprintf("Error %s IPsec mobile client settings", action), err) {
		return
	}

	diags.Append(data.Set(ctx, *c)...)
}

func (r *IPsecMobileClientResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data *IPsecMobileClientResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	r.save(ctx, data, "creating", &resp.Diagnostics)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

	if data.Apply.ValueBool() {
		err := r.client.ApplyIPsecMobileClientChanges(ctx)
		addWarning(&resp.Diagnostics, "Error applying IPsec mobile client changes", err)
	}
}

func (r *IPsecMobileClientResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data *IPsecMobileClientResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	c, err := r.client.GetIPsecMobileClient(ctx)
	if addError(&resp.Diagnostics, "Error reading IPsec mobile client settings", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *c)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *IPsecMobileClientResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data *IPsecMobileClientResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	r.save(ctx, data, "updating", &resp.Diagnostics)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

	if data.Apply.ValueBool() {
		err := r.client.ApplyIPsecMobileClientChanges(ctx)
		addWarning(&resp.Diagnostics, "Error applying IPsec mobile client changes", err)
	}
}

func (r *IPsecMobileClientResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data *IPsecMobileClientResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Disable mobile clients and clear the optional settings. pfSense requires
	// a user authentication source, so the current one is kept.
	var current pfsense.IPsecMobileClient
	resp.Diagnostics.Append(data.Value(ctx, &current)...)

	if resp.Diagnostics.HasError() {
		return
	}

	_, err := r.client.UpdateIPsecMobileClient(ctx, pfsense.IPsecMobileClient{UserSource: current.UserSource})
	if addError(&resp.Diagnostics, "Error disabling IPsec mobile clients", err) {
		return
	}

	resp.State.RemoveResource(ctx)

	if data.Apply.ValueBool() {
		err = r.client.ApplyIPsecMobileClientChanges(ctx)
		addWarning(&resp.Diagnostics, "Error applying IPsec mobile client changes", err)
	}
}

func (r *IPsecMobileClientResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	c, err := r.client.GetIPsecMobileClient(ctx)
	if addError(&resp.Diagnostics, "Error importing IPsec mobile client settings", err) {
		return
	}

	var data IPsecMobileClientResourceModel
	resp.Diagnostics.Append(data.Set(ctx, *c)...)

	if resp.Diagnostics.HasError() {
		return
	}

	data.Apply = types.BoolValue(defaultApply)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
