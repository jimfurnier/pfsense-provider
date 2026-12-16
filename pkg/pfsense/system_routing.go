package pfsense

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const (
	// DefaultGatewayAutomatic lets pfSense select the default gateway.
	DefaultGatewayAutomatic = "automatic"
	// DefaultGatewayNone disables the default gateway for an address family.
	DefaultGatewayNone = "none"

	defaultGatewayAutomaticConfig = ""
	defaultGatewayNoneConfig      = "-"
)

// SystemRouting holds the system-wide routing settings from System > Routing > Gateways.
type SystemRouting struct {
	DefaultGatewayIPv4 string
	DefaultGatewayIPv6 string
}

func (SystemRouting) DefaultGatewayKeywords() []string {
	return []string{DefaultGatewayAutomatic, DefaultGatewayNone}
}

func (r *SystemRouting) SetDefaultGatewayIPv4(gateway string) error {
	if err := validateDefaultGateway(gateway); err != nil {
		return fmt.Errorf("%w, default gateway ipv4 %w", ErrClientValidation, err)
	}

	r.DefaultGatewayIPv4 = gateway

	return nil
}

func (r *SystemRouting) SetDefaultGatewayIPv6(gateway string) error {
	if err := validateDefaultGateway(gateway); err != nil {
		return fmt.Errorf("%w, default gateway ipv6 %w", ErrClientValidation, err)
	}

	r.DefaultGatewayIPv6 = gateway

	return nil
}

func validateDefaultGateway(gateway string) error {
	if gateway == DefaultGatewayAutomatic || gateway == DefaultGatewayNone {
		return nil
	}

	if gateway == "" {
		return errors.New("must not be empty")
	}

	if len(gateway) > 31 || !gatewayNameRegex.MatchString(gateway) {
		return fmt.Errorf("must be %s or a valid gateway or gateway group name", strings.Join(SystemRouting{}.DefaultGatewayKeywords(), ", "))
	}

	return nil
}

// defaultGatewayFromConfig converts a config.xml defaultgw4/defaultgw6 value to its provider value.
func defaultGatewayFromConfig(value string) string {
	switch value {
	case defaultGatewayAutomaticConfig:
		return DefaultGatewayAutomatic
	case defaultGatewayNoneConfig:
		return DefaultGatewayNone
	default:
		return value
	}
}

// defaultGatewayToConfig converts a provider value to its config.xml defaultgw4/defaultgw6 value.
func defaultGatewayToConfig(value string) string {
	switch value {
	case DefaultGatewayAutomatic:
		return defaultGatewayAutomaticConfig
	case DefaultGatewayNone:
		return defaultGatewayNoneConfig
	default:
		return value
	}
}

type systemRoutingResponse struct {
	DefaultGW4 string `json:"defaultgw4"`
	DefaultGW6 string `json:"defaultgw6"`
}

func (pf *Client) getSystemRouting(ctx context.Context) (*SystemRouting, error) {
	command := "print(json_encode(array(" +
		"'defaultgw4' => (string)config_get_path('gateways/defaultgw4', '')," +
		"'defaultgw6' => (string)config_get_path('gateways/defaultgw6', '')" +
		")));"

	var resp systemRoutingResponse
	if err := pf.executePHPCommand(ctx, command, &resp); err != nil {
		return nil, err
	}

	return &SystemRouting{
		DefaultGatewayIPv4: defaultGatewayFromConfig(resp.DefaultGW4),
		DefaultGatewayIPv6: defaultGatewayFromConfig(resp.DefaultGW6),
	}, nil
}

func (pf *Client) GetSystemRouting(ctx context.Context) (*SystemRouting, error) {
	defer pf.read(&pf.mutexes.SystemRouting)()

	routing, err := pf.getSystemRouting(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w system routing, %w", ErrGetOperationFailed, err)
	}

	return routing, nil
}

type systemRoutingUpdateResponse struct {
	Errors []string `json:"errors"`
}

// UpdateSystemRouting sets the system default gateways. Each value must be automatic, none,
// or the name of an existing gateway or gateway group of the matching address family.
func (pf *Client) UpdateSystemRouting(ctx context.Context, req SystemRouting) (*SystemRouting, error) {
	defer pf.write(&pf.mutexes.SystemRouting)()

	// Mirrors the save logic of system_gateways.php, with validation added because a
	// direct config write bypasses the GUI's select list.
	command := fmt.Sprintf(
		"require_once('gwlb.inc');"+
			"$gws = get_gateways(GW_CACHE_DISABLED | GW_CACHE_INACTIVE);"+
			"foreach ((array)config_get_path('gateways/gateway_item', array()) as $item) {"+
			"if (is_array($item) && isset($item['name']) && !isset($gws[$item['name']])) { $gws[$item['name']] = $item; }"+
			"}"+
			"$groups = config_get_path('gateways/gateway_group', array());"+
			"$check = function ($value, $proto) use ($gws, $groups) {"+
			"if ($value === '' || $value === '-') { return null; }"+
			"if (isset($gws[$value])) {"+
			"return ($gws[$value]['ipprotocol'] === $proto) ? null : \"gateway '{$value}' is not an {$proto} gateway\";"+
			"}"+
			"foreach ((array)$groups as $group) {"+
			"if (!is_array($group) || ($group['name'] ?? '') !== $value) { continue; }"+
			"foreach ((array)($group['item'] ?? array()) as $item) {"+
			"$member = explode('|', $item)[0];"+
			"if (isset($gws[$member]) && $gws[$member]['ipprotocol'] === $proto) { return null; }"+
			"}"+
			"return \"gateway group '{$value}' has no {$proto} members\";"+
			"}"+
			"return \"gateway or gateway group '{$value}' does not exist\";"+
			"};"+
			"$v4 = '%s'; $v6 = '%s';"+
			"$errors = array_values(array_filter(array($check($v4, 'inet'), $check($v6, 'inet6'))));"+
			"if (count($errors) === 0 && "+
			"((string)config_get_path('gateways/defaultgw4', '') !== $v4 || (string)config_get_path('gateways/defaultgw6', '') !== $v6)) {"+
			"config_set_path('gateways/defaultgw4', $v4);"+
			"config_set_path('gateways/defaultgw6', $v6);"+
			"mark_subsystem_dirty('staticroutes');"+
			"write_config('Terraform: updated default gateways');"+
			"}"+
			"print(json_encode(array('errors' => $errors)));",
		phpEscape(defaultGatewayToConfig(req.DefaultGatewayIPv4)),
		phpEscape(defaultGatewayToConfig(req.DefaultGatewayIPv6)),
	)

	var resp systemRoutingUpdateResponse
	if err := pf.executePHPCommand(ctx, command, &resp); err != nil {
		return nil, fmt.Errorf("%w system routing, %w", ErrUpdateOperationFailed, err)
	}

	if len(resp.Errors) > 0 {
		return nil, fmt.Errorf("%w system routing, %w, %s", ErrUpdateOperationFailed, ErrServerValidation, strings.Join(resp.Errors, "; "))
	}

	routing, err := pf.getSystemRouting(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w system routing, %w", ErrUpdateOperationFailed, err)
	}

	return routing, nil
}

// ApplySystemRoutingChanges reloads routing the same way as applying gateway changes.
func (pf *Client) ApplySystemRoutingChanges(ctx context.Context) error {
	return pf.ApplyGatewayChanges(ctx)
}
