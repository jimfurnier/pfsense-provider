package pfsense

import (
	"strings"
	"testing"
)

const testYes = "yes"

// testSpecialNetworks mirrors getSpecialNetworks on the reference firewall.
func testSpecialNetworks() specialNetworks {
	return testRuleAddressNetworks().special
}

// testRuleAddressNetworks uses the reference firewall's get_specialnet() keys
// and configured interfaces; opt5 is configured but disabled.
func testRuleAddressNetworks() ruleAddressNetworks {
	return newRuleAddressNetworks(
		[]string{
			"any", "(self)", "pptp", "pppoe", "l2tp",
			"wanip", "lanip", "opt1ip", "opt2ip", "opt3ip", "opt4ip",
			"wan", "lan", "opt1", "opt2", "opt3", "opt4",
		},
		[]string{"wan", "lan", "opt1", "opt2", "opt3", "opt4", "opt5"},
	)
}

func TestFirewallRuleFormValues_PolicyFields(t *testing.T) {
	values := firewallRuleFormValues(FirewallRule{
		Type:          "pass",
		Interface:     "lan",
		IPProtocol:    "inet",
		Protocol:      "any",
		SourceAddress: "lan",
		DestAddress:   "any",
		Gateway:       "WanWithStarLinkBackup",
		Schedule:      "InternetHours",
		PFlow:         "enabled",
	}, testSpecialNetworks())

	want := map[string]string{
		"gateway":     "WanWithStarLinkBackup",
		"sched":       "InternetHours",
		"pflow":       "enabled",
		"statepolicy": "",
	}

	for key, value := range want {
		if got, ok := values[key]; !ok || len(got) != 1 || got[0] != value {
			t.Errorf("%s = %v, want [%q]", key, got, value)
		}
	}
}

func TestFirewallRuleFormValues_EmptyPolicyFieldsArePosted(t *testing.T) {
	values := firewallRuleFormValues(FirewallRule{Type: "block", Interface: "opt4", IPProtocol: "inet", Protocol: "any", SourceAddress: "any", DestAddress: "any"}, testSpecialNetworks())

	// Posting empty values clears a gateway or schedule removed from the configuration.
	for _, key := range []string{"gateway", "sched", "pflow", "statepolicy"} {
		if got, ok := values[key]; !ok || len(got) != 1 || got[0] != "" {
			t.Errorf("%s = %v, want [\"\"]", key, got)
		}
	}
}

func TestFirewallRuleFormValues_Addresses(t *testing.T) {
	tests := []struct {
		name     string
		address  string
		wantType string
		wantAddr string
		wantMask string
	}{
		{"any", "any", "any", "", ""},
		{"lan subnet", "lan", "lan", "", ""},
		{"wan subnet", "wan", "wan", "", ""},
		{"disabled interface subnet", "opt5", "opt5", "", ""},
		{"interface address", "opt1ip", "opt1ip", "", ""},
		{"self", "(self)", "(self)", "", ""},
		{"cidr", "192.168.4.0/24", "network", "192.168.4.0", "24"},
		{"host", "192.168.5.53", "single", "192.168.5.53", "32"},
		{"alias", "Restricted", "single", "Restricted", "32"},
		{"alias with interface prefix", "lanhosts", "single", "lanhosts", "32"},
		{"alias ending in net", "vpnnet", "single", "vpnnet", "32"},
		{"alias ending in ip", "cameraip", "single", "cameraip", "32"},
		{"unknown interface", "opt12", "single", "opt12", "32"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := firewallRuleFormValues(FirewallRule{
				Type: "pass", Interface: "lan", IPProtocol: "inet", Protocol: "any",
				SourceAddress: tt.address, DestAddress: tt.address,
			}, testSpecialNetworks())

			for _, prefix := range []string{"src", "dst"} {
				if got := values.Get(prefix + "type"); got != tt.wantType {
					t.Errorf("%stype = %q, want %q", prefix, got, tt.wantType)
				}

				if got := values.Get(prefix); got != tt.wantAddr {
					t.Errorf("%s = %q, want %q", prefix, got, tt.wantAddr)
				}

				if got := values.Get(prefix + "mask"); got != tt.wantMask {
					t.Errorf("%smask = %q, want %q", prefix, got, tt.wantMask)
				}
			}
		})
	}
}

func TestParseFirewallRuleResponse_PolicyFields(t *testing.T) {
	quick := testYes
	floating := testYes
	disabled := ""

	r, err := parseFirewallRuleResponse(firewallRuleResponse{
		Type:        "pass",
		Interface:   "lan",
		IPProtocol:  "inet46",
		Source:      map[string]any{"address": "Restricted"},
		Destination: map[string]any{"any": ""},
		Gateway:     "WanPrimaryOnly",
		Schedule:    "InternetHours",
		PFlow:       "enabled",
		Disabled:    &disabled,
		Floating:    &floating,
		Quick:       &quick,
		Direction:   "any",
		Tracker:     "1794180632",
	})
	if err != nil {
		t.Fatalf("parseFirewallRuleResponse() error = %v", err)
	}

	if r.Gateway != "WanPrimaryOnly" || r.Schedule != "InternetHours" || r.PFlow != "enabled" || r.StatePolicy != "" {
		t.Errorf("policy fields = %q/%q/%q/%q", r.Gateway, r.Schedule, r.PFlow, r.StatePolicy)
	}

	if !r.Disabled || !r.Floating || !r.Quick {
		t.Errorf("Disabled = %v, Floating = %v, Quick = %v, want all true", r.Disabled, r.Floating, r.Quick)
	}

	if r.SourceAddress != "Restricted" || r.Protocol != "any" {
		t.Errorf("SourceAddress = %q, Protocol = %q", r.SourceAddress, r.Protocol)
	}
}

func TestNewSpecialNetworks_SkipsIPAddresses(t *testing.T) {
	special := newSpecialNetworks([]string{"lan", "192.168.5.100", "2001:db8::1", ""})

	if !special.has("lan") {
		t.Error("lan should be special")
	}

	for _, addr := range []string{"192.168.5.100", "2001:db8::1", ""} {
		if special.has(addr) {
			t.Errorf("%q should not be special", addr)
		}
	}
}

func TestSpecialNetworks_NilFallsBackToHeuristic(t *testing.T) {
	var special specialNetworks

	if !special.has("lan") || !special.has("opt1ip") || special.has("Restricted") {
		t.Error("nil set should use the name-based fallback")
	}
}

func TestFirewallRuleFormValues_Tracker(t *testing.T) {
	tests := []struct {
		name    string
		tracker string
		want    string
	}{
		{"update keeps the tracker", "1797521769", "1797521769"},
		{"default rule tracker", "0100000101", "0100000101"},
		{"create has no tracker", "", ""},
		{"bulk placeholder is not posted", "pending-3", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := firewallRuleFormValues(FirewallRule{
				Type: "pass", Interface: "opt2", IPProtocol: "inet", Protocol: "any",
				SourceAddress: "any", DestAddress: "any", Tracker: tt.tracker,
			}, testSpecialNetworks())

			if got := values.Get("tracker"); got != tt.want {
				t.Errorf("tracker = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRuleAddressNetworks_DisabledInterface(t *testing.T) {
	networks := testRuleAddressNetworks()

	if !networks.special.has("opt5") || !networks.special.has("opt5ip") {
		t.Error("disabled opt5 should still be a special network for NAT writes")
	}

	ok := FirewallRule{Interface: "opt1", SourceAddress: "opt1", DestAddress: "lan"}
	if err := networks.checkFirewallRuleInterfaces(ok); err != nil {
		t.Errorf("enabled interfaces rejected: %v", err)
	}

	for _, rule := range []FirewallRule{
		{Interface: "opt5", SourceAddress: "any", DestAddress: "any"},
		{Interface: "opt1", SourceAddress: "opt5", DestAddress: "opt1"},
		{Interface: "opt4", SourceAddress: "opt4", DestAddress: "opt5ip"},
		{Interface: "wan,opt5", SourceAddress: "any", DestAddress: "any", Floating: true},
	} {
		err := networks.checkFirewallRuleInterfaces(rule)
		if err == nil || !strings.Contains(err.Error(), "disabled interface") {
			t.Errorf("rule %+v: error = %v, want disabled interface error", rule, err)
		}
	}
}
