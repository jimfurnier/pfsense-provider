package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ resource.Resource                = (*SystemRoutingResource)(nil)
	_ resource.ResourceWithConfigure   = (*SystemRoutingResource)(nil)
	_ resource.ResourceWithImportState = (*SystemRoutingResource)(nil)
)

type SystemRoutingResourceModel struct {
	SystemRoutingModel
	Apply types.Bool `tfsdk:"apply"`
}

func NewSystemRoutingResource() resource.Resource { //nolint:ireturn
	return &SystemRoutingResource{}
}

type SystemRoutingResource struct {
	client *pfsense.Client
}

func (r *SystemRoutingResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_system_routing", req.ProviderTypeName)
}

func (r *SystemRoutingResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	descriptions := SystemRoutingModel{}.descriptions()

	resp.Schema = schema.Schema{
		Description:         "System routing settings, including the default IPv4 and IPv6 gateways. This is a singleton resource — only one instance can exist per pfSense installation. Destroying it resets both default gateways to 'automatic'.",
		MarkdownDescription: "[System routing](https://docs.netgate.com/pfsense/en/latest/routing/gateway-configure.html) settings, including the default IPv4 and IPv6 gateways. This is a **singleton** resource — only one instance can exist per pfSense installation. Destroying it resets both default gateways to `automatic`.",
		Attributes: map[string]schema.Attribute{
			"default_gateway_ipv4": schema.StringAttribute{
				Description:         descriptions["default_gateway_ipv4"].Description,
				MarkdownDescription: descriptions["default_gateway_ipv4"].MarkdownDescription,
				Computed:            true,
				Optional:            true,
				Default:             stringdefault.StaticString(pfsense.DefaultGatewayAutomatic),
				Validators:          defaultGatewayValidators(),
			},
			"default_gateway_ipv6": schema.StringAttribute{
				Description:         descriptions["default_gateway_ipv6"].Description,
				MarkdownDescription: descriptions["default_gateway_ipv6"].MarkdownDescription,
				Computed:            true,
				Optional:            true,
				Default:             stringdefault.StaticString(pfsense.DefaultGatewayAutomatic),
				Validators:          defaultGatewayValidators(),
			},
			"apply": schema.BoolAttribute{
				Description:         applyDescription,
				MarkdownDescription: applyMarkdownDescription,
				Computed:            true,
				Optional:            true,
				Default:             booldefault.StaticBool(defaultApply),
			},
		},
	}
}

func defaultGatewayValidators() []validator.String {
	return []validator.String{
		stringvalidator.LengthBetween(1, 31),
	}
}

func (r *SystemRoutingResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	client, ok := configureResourceClient(req, resp)
	if !ok {
		return
	}

	r.client = client
}

func (r *SystemRoutingResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data *SystemRoutingResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	r.write(ctx, data, "creating", &resp.State, &resp.Diagnostics)
}

func (r *SystemRoutingResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data *SystemRoutingResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	routing, err := r.client.GetSystemRouting(ctx)
	if addError(&resp.Diagnostics, "Error reading system routing settings", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *routing)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *SystemRoutingResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data *SystemRoutingResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	r.write(ctx, data, "updating", &resp.State, &resp.Diagnostics)
}

func (r *SystemRoutingResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data *SystemRoutingResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	defaults := pfsense.SystemRouting{
		DefaultGatewayIPv4: pfsense.DefaultGatewayAutomatic,
		DefaultGatewayIPv6: pfsense.DefaultGatewayAutomatic,
	}

	_, err := r.client.UpdateSystemRouting(ctx, defaults)
	if addError(&resp.Diagnostics, "Error resetting system routing settings to defaults", err) {
		return
	}

	resp.State.RemoveResource(ctx)

	if data.Apply.ValueBool() {
		err = r.client.ApplySystemRoutingChanges(ctx)
		addWarning(&resp.Diagnostics, "Error applying system routing changes", err)
	}
}

func (r *SystemRoutingResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	routing, err := r.client.GetSystemRouting(ctx)
	if addError(&resp.Diagnostics, "Error importing system routing settings", err) {
		return
	}

	var data SystemRoutingResourceModel
	resp.Diagnostics.Append(data.Set(ctx, *routing)...)

	if resp.Diagnostics.HasError() {
		return
	}

	data.Apply = types.BoolValue(defaultApply)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// write sends the planned settings to pfSense, stores the result, and applies it when requested.
func (r *SystemRoutingResource) write(ctx context.Context, data *SystemRoutingResourceModel, action string, state *tfsdk.State, diags *diag.Diagnostics) {
	var routingReq pfsense.SystemRouting
	diags.Append(data.Value(ctx, &routingReq)...)

	if diags.HasError() {
		return
	}

	routing, err := r.client.UpdateSystemRouting(ctx, routingReq)
	if addError(diags, fmt.Sprintf("Error %s system routing settings", action), err) {
		return
	}

	diags.Append(data.Set(ctx, *routing)...)

	if diags.HasError() {
		return
	}

	diags.Append(state.Set(ctx, data)...)

	if data.Apply.ValueBool() {
		err = r.client.ApplySystemRoutingChanges(ctx)
		addWarning(diags, "Error applying system routing changes", err)
	}
}
