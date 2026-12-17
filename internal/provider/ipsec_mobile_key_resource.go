package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ resource.Resource                = (*IPsecMobileKeyResource)(nil)
	_ resource.ResourceWithConfigure   = (*IPsecMobileKeyResource)(nil)
	_ resource.ResourceWithImportState = (*IPsecMobileKeyResource)(nil)
)

type IPsecMobileKeyResourceModel struct {
	IPsecMobileKeyModel
	Apply types.Bool `tfsdk:"apply"`
}

func NewIPsecMobileKeyResource() resource.Resource { //nolint:ireturn
	return &IPsecMobileKeyResource{}
}

type IPsecMobileKeyResource struct {
	client *pfsense.Client
}

func (r *IPsecMobileKeyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_ipsec_mobile_key", req.ProviderTypeName)
}

func (r *IPsecMobileKeyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	descriptions := IPsecMobileKeyModel{}.descriptions()

	optionalString := func(name string) schema.StringAttribute {
		return schema.StringAttribute{
			Description: descriptions[name].Description,
			Computed:    true,
			Optional:    true,
			Default:     stringdefault.StaticString(""),
		}
	}

	resp.Schema = schema.Schema{
		Description:         "IPsec mobile client pre-shared key or EAP secret (VPN > IPsec > Pre-Shared Keys), identified by its identifier.",
		MarkdownDescription: "IPsec mobile client [pre-shared key or EAP secret](https://docs.netgate.com/pfsense/en/latest/vpn/ipsec/configure-mobile.html) (**VPN > IPsec > Pre-Shared Keys**), identified by its identifier.",
		Attributes: map[string]schema.Attribute{
			"ident": schema.StringAttribute{
				Description:   descriptions["ident"].Description,
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators:    []validator.String{stringvalidator.LengthAtLeast(1)},
			},
			"type": schema.StringAttribute{
				Description: descriptions["type"].Description,
				Required:    true,
				Validators:  []validator.String{stringvalidator.OneOf(pfsense.IPsecMobileKey{}.TypeOptions()...)},
			},
			"psk": schema.StringAttribute{
				Description:   descriptions["psk"].Description,
				Optional:      true,
				Computed:      true,
				Sensitive:     true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"ident_type": schema.StringAttribute{
				Description: descriptions["ident_type"].Description,
				Computed:    true,
				Optional:    true,
				Default:     stringdefault.StaticString("none"),
				Validators:  []validator.String{stringvalidator.OneOf(pfsense.IPsecMobileKey{}.IdentTypeOptions()...)},
			},
			"pool_address": optionalString("pool_address"),
			"pool_netbits": optionalString("pool_netbits"),
			"dns_address":  optionalString("dns_address"),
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

func (r *IPsecMobileKeyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	client, ok := configureResourceClient(req, resp)
	if !ok {
		return
	}

	r.client = client
}

func (r *IPsecMobileKeyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data *IPsecMobileKeyResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if data.PSK.IsNull() || data.PSK.IsUnknown() || data.PSK.ValueString() == "" {
		resp.Diagnostics.AddAttributeError(path.Root("psk"), "Missing pre-shared key", "psk is required to create an IPsec mobile key.")

		return
	}

	var kReq pfsense.IPsecMobileKey
	resp.Diagnostics.Append(data.Value(ctx, &kReq)...)

	if resp.Diagnostics.HasError() {
		return
	}

	k, err := r.client.CreateIPsecMobileKey(ctx, kReq)
	if addError(&resp.Diagnostics, "Error creating IPsec mobile key", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *k)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

	if data.Apply.ValueBool() {
		err = r.client.ApplyIPsecChanges(ctx)
		addWarning(&resp.Diagnostics, "Error applying IPsec changes", err)
	}
}

func (r *IPsecMobileKeyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data *IPsecMobileKeyResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	k, err := r.client.GetIPsecMobileKey(ctx, data.Ident.ValueString())
	if errors.Is(err, pfsense.ErrNotFound) {
		resp.State.RemoveResource(ctx)

		return
	}

	if addError(&resp.Diagnostics, "Error reading IPsec mobile key", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *k)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *IPsecMobileKeyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data *IPsecMobileKeyResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	var kReq pfsense.IPsecMobileKey
	resp.Diagnostics.Append(data.Value(ctx, &kReq)...)

	if resp.Diagnostics.HasError() {
		return
	}

	k, err := r.client.UpdateIPsecMobileKey(ctx, kReq)
	if addError(&resp.Diagnostics, "Error updating IPsec mobile key", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *k)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

	if data.Apply.ValueBool() {
		err = r.client.ApplyIPsecChanges(ctx)
		addWarning(&resp.Diagnostics, "Error applying IPsec changes", err)
	}
}

func (r *IPsecMobileKeyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data *IPsecMobileKeyResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.DeleteIPsecMobileKey(ctx, data.Ident.ValueString())
	if addError(&resp.Diagnostics, "Error deleting IPsec mobile key", err) {
		return
	}

	resp.State.RemoveResource(ctx)

	if data.Apply.ValueBool() {
		err = r.client.ApplyIPsecChanges(ctx)
		addWarning(&resp.Diagnostics, "Error applying IPsec changes", err)
	}
}

func (r *IPsecMobileKeyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("ident"), req, resp)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), types.BoolValue(defaultApply))...)
}
