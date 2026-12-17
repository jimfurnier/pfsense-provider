package provider

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ resource.Resource                = (*DHCPv4AddressPoolResource)(nil)
	_ resource.ResourceWithConfigure   = (*DHCPv4AddressPoolResource)(nil)
	_ resource.ResourceWithImportState = (*DHCPv4AddressPoolResource)(nil)
)

type DHCPv4AddressPoolResourceModel struct {
	DHCPv4AddressPoolModel
	Apply types.Bool `tfsdk:"apply"`
}

func NewDHCPv4AddressPoolResource() resource.Resource { //nolint:ireturn
	return &DHCPv4AddressPoolResource{}
}

type DHCPv4AddressPoolResource struct {
	client *pfsense.Client
}

func (r *DHCPv4AddressPoolResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_dhcpv4_address_pool", req.ProviderTypeName)
}

func (r *DHCPv4AddressPoolResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	descriptions := DHCPv4AddressPoolModel{}.descriptions()

	resp.Schema = schema.Schema{
		Description:         "Additional DHCPv4 address pool on an interface's DHCP server. A pool is identified by its interface and range start; changing either replaces the pool.",
		MarkdownDescription: "Additional DHCPv4 [address pool](https://docs.netgate.com/pfsense/en/latest/services/dhcp/ipv4.html) on an interface's DHCP server (**Services > DHCP Server > Additional Pools**). A pool is identified by its interface and range start; changing either replaces the pool.",
		Attributes: map[string]schema.Attribute{
			"interface": schema.StringAttribute{
				Description: descriptions["interface"].Description,
				Required:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringIsInterface(),
				},
			},
			"range_from": schema.StringAttribute{
				Description: descriptions["range_from"].Description,
				Required:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringIsIPAddress("IPv4"),
				},
			},
			"range_to": schema.StringAttribute{
				Description: descriptions["range_to"].Description,
				Required:    true,
				Validators: []validator.String{
					stringIsIPAddress("IPv4"),
				},
			},
			"description": schema.StringAttribute{
				Description: descriptions["description"].Description,
				Optional:    true,
			},
			"dns_servers": schema.ListAttribute{
				Description: descriptions["dns_servers"].Description,
				Optional:    true,
				ElementType: types.StringType,
				Validators: []validator.List{
					listvalidator.SizeAtMost(pfsense.DHCPv4AddressPoolMaxDNSServers),
				},
			},
			"gateway": schema.StringAttribute{
				Description: descriptions["gateway"].Description,
				Optional:    true,
				Validators: []validator.String{
					stringIsIPAddress("IPv4"),
				},
			},
			"domain_name": schema.StringAttribute{
				Description: descriptions["domain_name"].Description,
				Optional:    true,
			},
			"domain_search_list": schema.ListAttribute{
				Description: descriptions["domain_search_list"].Description,
				Optional:    true,
				ElementType: types.StringType,
			},
			"wins_servers": schema.ListAttribute{
				Description: descriptions["wins_servers"].Description,
				Optional:    true,
				ElementType: types.StringType,
				Validators: []validator.List{
					listvalidator.SizeAtMost(pfsense.DHCPv4AddressPoolMaxWINSServers),
				},
			},
			"ntp_servers": schema.ListAttribute{
				Description: descriptions["ntp_servers"].Description,
				Optional:    true,
				ElementType: types.StringType,
				Validators: []validator.List{
					listvalidator.SizeAtMost(pfsense.DHCPv4AddressPoolMaxNTPServers),
				},
			},
			"tftp_server": schema.StringAttribute{
				Description: descriptions["tftp_server"].Description,
				Optional:    true,
			},
			"ldap_server": schema.StringAttribute{
				Description: descriptions["ldap_server"].Description,
				Optional:    true,
			},
			"mac_allow": schema.StringAttribute{
				Description: descriptions["mac_allow"].Description,
				Optional:    true,
			},
			"mac_deny": schema.StringAttribute{
				Description: descriptions["mac_deny"].Description,
				Optional:    true,
			},
			"deny_unknown": schema.BoolAttribute{
				Description: descriptions["deny_unknown"].Description,
				Computed:    true,
				Optional:    true,
				Default:     booldefault.StaticBool(false),
			},
			"kea_custom_configuration": schema.StringAttribute{
				Description: descriptions["kea_custom_configuration"].Description,
				Optional:    true,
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

func (r *DHCPv4AddressPoolResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	client, ok := configureResourceClient(req, resp)
	if !ok {
		return
	}

	r.client = client
}

func (r *DHCPv4AddressPoolResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data *DHCPv4AddressPoolResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	var poolReq pfsense.DHCPv4AddressPool
	resp.Diagnostics.Append(data.Value(ctx, &poolReq)...)

	if resp.Diagnostics.HasError() {
		return
	}

	pool, err := r.client.CreateDHCPv4AddressPool(ctx, poolReq)
	if addError(&resp.Diagnostics, "Error creating DHCPv4 address pool", err) {
		return
	}

	r.saveAndApply(ctx, data, *pool, &resp.State, &resp.Diagnostics)
}

func (r *DHCPv4AddressPoolResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data *DHCPv4AddressPoolResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	rangeFrom, err := netip.ParseAddr(data.RangeFrom.ValueString())
	if addError(&resp.Diagnostics, "Range from cannot be parsed", err) {
		return
	}

	pool, err := r.client.GetDHCPv4AddressPool(ctx, data.Interface.ValueString(), rangeFrom)
	if errors.Is(err, pfsense.ErrNotFound) {
		resp.State.RemoveResource(ctx)

		return
	}

	if addError(&resp.Diagnostics, "Error reading DHCPv4 address pool", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *pool)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *DHCPv4AddressPoolResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data *DHCPv4AddressPoolResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	var poolReq pfsense.DHCPv4AddressPool
	resp.Diagnostics.Append(data.Value(ctx, &poolReq)...)

	if resp.Diagnostics.HasError() {
		return
	}

	pool, err := r.client.UpdateDHCPv4AddressPool(ctx, poolReq)
	if addError(&resp.Diagnostics, "Error updating DHCPv4 address pool", err) {
		return
	}

	r.saveAndApply(ctx, data, *pool, &resp.State, &resp.Diagnostics)
}

func (r *DHCPv4AddressPoolResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data *DHCPv4AddressPoolResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	rangeFrom, err := netip.ParseAddr(data.RangeFrom.ValueString())
	if addError(&resp.Diagnostics, "Range from cannot be parsed", err) {
		return
	}

	err = r.client.DeleteDHCPv4AddressPool(ctx, data.Interface.ValueString(), rangeFrom)
	if errors.Is(err, pfsense.ErrNotFound) {
		resp.State.RemoveResource(ctx)

		return
	}

	if addError(&resp.Diagnostics, "Error deleting DHCPv4 address pool", err) {
		return
	}

	resp.State.RemoveResource(ctx)

	if data.Apply.ValueBool() {
		err = r.client.ApplyDHCPv4Changes(ctx, data.Interface.ValueString())
		addWarning(&resp.Diagnostics, "Error applying DHCPv4 changes", err)
	}
}

// ImportState accepts "interface,range_from", e.g. "lan,192.168.5.201".
func (r *DHCPv4AddressPoolResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	iface, rangeFrom, err := parseDHCPv4AddressPoolImportID(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Unexpected Import Identifier", err.Error())

		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("interface"), types.StringValue(iface))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("range_from"), types.StringValue(rangeFrom.String()))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), types.BoolValue(defaultApply))...)
}

func (r *DHCPv4AddressPoolResource) saveAndApply(ctx context.Context, data *DHCPv4AddressPoolResourceModel, pool pfsense.DHCPv4AddressPool, state *tfsdk.State, diags *diag.Diagnostics) {
	diags.Append(data.Set(ctx, pool)...)

	if diags.HasError() {
		return
	}

	diags.Append(state.Set(ctx, data)...)

	if diags.HasError() || !data.Apply.ValueBool() {
		return
	}

	err := r.client.ApplyDHCPv4Changes(ctx, data.Interface.ValueString())
	addWarning(diags, "Error applying DHCPv4 changes", err)
}

// parseDHCPv4AddressPoolImportID splits an "interface,range_from" import ID.
func parseDHCPv4AddressPoolImportID(id string) (string, netip.Addr, error) {
	parts := strings.Split(id, ",")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", netip.Addr{}, fmt.Errorf("expected import identifier with format: interface,range_from. Got: %q", id)
	}

	rangeFrom, err := netip.ParseAddr(parts[1])
	if err != nil || !rangeFrom.Is4() {
		return "", netip.Addr{}, fmt.Errorf("range_from in import identifier %q must be an IPv4 address", id)
	}

	return parts[0], rangeFrom, nil
}
