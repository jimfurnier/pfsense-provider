package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

const natOutboundDefaultMode = "automatic"

var (
	_ resource.Resource                = &FirewallNATOutboundModeResource{}
	_ resource.ResourceWithConfigure   = &FirewallNATOutboundModeResource{}
	_ resource.ResourceWithImportState = &FirewallNATOutboundModeResource{}
)

type FirewallNATOutboundModeResourceModel struct {
	Mode types.String `tfsdk:"mode"`
}

type FirewallNATOutboundModeResource struct {
	client *pfsense.Client
}

func NewFirewallNATOutboundModeResource() resource.Resource { //nolint:ireturn
	return &FirewallNATOutboundModeResource{}
}

func (r *FirewallNATOutboundModeResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_firewall_nat_outbound_mode", req.ProviderTypeName)
}

func (r *FirewallNATOutboundModeResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Outbound NAT mode, shown under Firewall > NAT > Outbound. Changing the mode only updates the setting and reloads the filter; unlike the webConfigurator, it never generates outbound NAT rules. Destroying this resource resets the mode to automatic.",
		MarkdownDescription: "[Outbound NAT](https://docs.netgate.com/pfsense/en/latest/nat/outbound.html) mode, shown under **Firewall > NAT > Outbound**. Changing the mode only updates the setting and reloads the filter; unlike the webConfigurator, it never generates outbound NAT rules. Destroying this resource resets the mode to `automatic`.",
		Attributes: map[string]schema.Attribute{
			"mode": schema.StringAttribute{
				Description:         fmt.Sprintf("Outbound NAT mode. Options: %s.", wrapElementsJoin(pfsense.NATOutboundRule{}.Modes(), "'")),
				MarkdownDescription: fmt.Sprintf("Outbound NAT mode. Options: %s.", wrapElementsJoin(pfsense.NATOutboundRule{}.Modes(), "`")),
				Required:            true,
				Validators: []validator.String{
					stringvalidator.OneOf(pfsense.NATOutboundRule{}.Modes()...),
				},
			},
		},
	}
}

func (r *FirewallNATOutboundModeResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	client, ok := configureResourceClient(req, resp)
	if !ok {
		return
	}

	r.client = client
}

func (r *FirewallNATOutboundModeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data *FirewallNATOutboundModeResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	r.setMode(ctx, data, "Error creating NAT outbound mode", &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *FirewallNATOutboundModeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data *FirewallNATOutboundModeResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	mode, err := r.client.GetNATOutboundMode(ctx)
	if addError(&resp.Diagnostics, "Error reading NAT outbound mode", err) {
		return
	}

	data.Mode = types.StringValue(mode)
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *FirewallNATOutboundModeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data *FirewallNATOutboundModeResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	r.setMode(ctx, data, "Error updating NAT outbound mode", &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// Delete resets the mode to the pfSense default.
func (r *FirewallNATOutboundModeResource) Delete(ctx context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	err := r.client.SetNATOutboundMode(ctx, natOutboundDefaultMode)
	addError(&resp.Diagnostics, "Error resetting NAT outbound mode", err)
}

// ImportState adopts the current mode. The ID is informational (for example
// "nat_outbound_mode"); the mode is always read from pfSense.
func (r *FirewallNATOutboundModeResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	mode, err := r.client.GetNATOutboundMode(ctx)
	if addError(&resp.Diagnostics, "Error importing NAT outbound mode", err) {
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("mode"), types.StringValue(mode))...)
}

func (r *FirewallNATOutboundModeResource) setMode(ctx context.Context, data *FirewallNATOutboundModeResourceModel, summary string, diags *diag.Diagnostics) {
	if addError(diags, summary, r.client.SetNATOutboundMode(ctx, data.Mode.ValueString())) {
		return
	}

	mode, err := r.client.GetNATOutboundMode(ctx)
	if addError(diags, summary, err) {
		return
	}

	data.Mode = types.StringValue(mode)
}
