package pfsense

import (
	"context"
	"fmt"
	"net"
	"strings"
)

// specialNetworks is the set of pfSense source/destination keywords (for
// example "any", "(self)", "lan", "lanip", "opt1", interface groups, and client
// networks) that are stored as network values instead of addresses or aliases.
// A nil set falls back to isSpecialAddress, which guesses from the name.
type specialNetworks map[string]bool

func (s specialNetworks) has(addr string) bool {
	if s == nil {
		return isSpecialAddress(addr)
	}

	return s[addr]
}

// ruleAddressNetworks holds the special networks for rule addresses and the
// configured interfaces that are disabled. pfSense omits disabled interfaces
// from its keyword list and rejects them in the rule form, but rules created
// while they were enabled still reference them.
type ruleAddressNetworks struct {
	special  specialNetworks
	disabled map[string]bool
}

// getRuleAddressNetworks reads the keywords pfSense offers for rule addresses
// and every configured interface. Configured interfaces missing from the
// keyword list are disabled; they and their "<interface>ip" form still count as
// special networks so NAT entries written directly to the configuration keep
// their network form. IP addresses, such as virtual IPs, are excluded.
func (pf *Client) getRuleAddressNetworks(ctx context.Context) (ruleAddressNetworks, error) {
	command := "require_once('util.inc');" +
		"require_once('interfaces.inc');" +
		"print(json_encode(array(" +
		"'special' => array_values(array_map('strval', array_keys(get_specialnet('', [])))), " +
		"'interfaces' => array_values(array_map('strval', array_keys(config_get_path('interfaces', array()))))" +
		")));"

	var resp struct {
		Special    []string `json:"special"`
		Interfaces []string `json:"interfaces"`
	}

	if err := pf.executePHPCommand(ctx, command, &resp); err != nil {
		return ruleAddressNetworks{}, fmt.Errorf("%w special networks, %w", ErrGetOperationFailed, err)
	}

	return newRuleAddressNetworks(resp.Special, resp.Interfaces), nil
}

func (pf *Client) getSpecialNetworks(ctx context.Context) (specialNetworks, error) {
	networks, err := pf.getRuleAddressNetworks(ctx)
	if err != nil {
		return nil, err
	}

	return networks.special, nil
}

func newRuleAddressNetworks(special []string, interfaces []string) ruleAddressNetworks {
	networks := ruleAddressNetworks{special: newSpecialNetworks(special), disabled: map[string]bool{}}

	for _, iface := range interfaces {
		if iface == "" || networks.special[iface] {
			continue
		}

		networks.disabled[iface] = true
		networks.disabled[iface+"ip"] = true
		networks.special[iface] = true
		networks.special[iface+"ip"] = true
	}

	return networks
}

func newSpecialNetworks(names []string) specialNetworks {
	special := make(specialNetworks, len(names))

	for _, name := range names {
		if name == "" || net.ParseIP(name) != nil {
			continue
		}

		special[name] = true
	}

	return special
}

// checkFirewallRuleInterfaces returns an error when the rule uses a disabled
// interface, which the rule form rejects with an unrelated validation message.
func (n ruleAddressNetworks) checkFirewallRuleInterfaces(rule FirewallRule) error {
	var disabled []string

	for _, iface := range strings.Split(rule.Interface, ",") {
		if n.disabled[iface] {
			disabled = append(disabled, fmt.Sprintf("interface %q", iface))
		}
	}

	if n.disabled[rule.SourceAddress] {
		disabled = append(disabled, fmt.Sprintf("source %q", rule.SourceAddress))
	}

	if n.disabled[rule.DestAddress] {
		disabled = append(disabled, fmt.Sprintf("destination %q", rule.DestAddress))
	}

	if len(disabled) > 0 {
		return fmt.Errorf("%w, rule uses a disabled interface (%s); pfSense only saves rules for enabled interfaces, so enable it first", ErrClientValidation, strings.Join(disabled, ", "))
	}

	return nil
}
