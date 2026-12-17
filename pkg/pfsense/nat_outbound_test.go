package pfsense

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestNATOutboundRule_SetInterface(t *testing.T) {
	tests := []struct {
		name    string
		iface   string
		wantErr bool
	}{
		{"wan", "wan", false},
		{"lan", "lan", false},
		{"opt1", "opt1", false},
		{"empty", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r NATOutboundRule

			err := r.SetInterface(tt.iface)
			if (err != nil) != tt.wantErr {
				t.Errorf("SetInterface(%q) error = %v, wantErr %v", tt.iface, err, tt.wantErr)
			}

			if err == nil && r.Interface != tt.iface {
				t.Errorf("SetInterface(%q) got %q", tt.iface, r.Interface)
			}
		})
	}
}

func TestNATOutboundRule_SetProtocol(t *testing.T) {
	tests := []struct {
		name    string
		proto   string
		wantErr bool
	}{
		{"empty_any", "", false},
		{"tcp", "tcp", false},
		{"udp", "udp", false},
		{"tcp_udp", "tcp/udp", false},
		{"icmp", "icmp", false},
		{"esp", "esp", false},
		{"ah", "ah", false},
		{"gre", "gre", false},
		{"ipv6", "ipv6", false},
		{"igmp", "igmp", false},
		{"pim", "pim", false},
		{"ospf", "ospf", false},
		{"invalid", "invalid", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r NATOutboundRule

			err := r.SetProtocol(tt.proto)
			if (err != nil) != tt.wantErr {
				t.Errorf("SetProtocol(%q) error = %v, wantErr %v", tt.proto, err, tt.wantErr)
			}

			if err == nil && r.Protocol != tt.proto {
				t.Errorf("SetProtocol(%q) got %q", tt.proto, r.Protocol)
			}
		})
	}
}

func TestNATOutboundRule_SetPoolOpts(t *testing.T) {
	tests := []struct {
		name    string
		opts    string
		wantErr bool
	}{
		{"empty", "", false},
		{"round_robin", "round-robin", false},
		{"round_robin_sticky", "round-robin sticky-address", false},
		{"random", "random", false},
		{"random_sticky", "random sticky-address", false},
		{"source_hash", "source-hash", false},
		{"bitmask", "bitmask", false},
		{"invalid", "invalid", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r NATOutboundRule

			err := r.SetPoolOpts(tt.opts)
			if (err != nil) != tt.wantErr {
				t.Errorf("SetPoolOpts(%q) error = %v, wantErr %v", tt.opts, err, tt.wantErr)
			}

			if err == nil && r.PoolOpts != tt.opts {
				t.Errorf("SetPoolOpts(%q) got %q", tt.opts, r.PoolOpts)
			}
		})
	}
}

func TestNATOutboundRule_SetSourceAddress(t *testing.T) {
	var r NATOutboundRule
	if err := r.SetSourceAddress("192.168.1.0/24"); err != nil {
		t.Errorf("SetSourceAddress() unexpected error: %v", err)
	}
	if r.SourceAddress != "192.168.1.0/24" {
		t.Errorf("got %q, want %q", r.SourceAddress, "192.168.1.0/24")
	}
}

func TestNATOutboundRule_SetSourcePort(t *testing.T) {
	var r NATOutboundRule
	if err := r.SetSourcePort("443"); err != nil {
		t.Errorf("SetSourcePort() unexpected error: %v", err)
	}
	if r.SourcePort != "443" {
		t.Errorf("got %q, want %q", r.SourcePort, "443")
	}
}

func TestNATOutboundRule_SetDestAddress(t *testing.T) {
	var r NATOutboundRule
	if err := r.SetDestAddress("10.0.0.0/8"); err != nil {
		t.Errorf("SetDestAddress() unexpected error: %v", err)
	}
	if r.DestAddress != "10.0.0.0/8" {
		t.Errorf("got %q, want %q", r.DestAddress, "10.0.0.0/8")
	}
}

func TestNATOutboundRule_SetDestPort(t *testing.T) {
	var r NATOutboundRule
	if err := r.SetDestPort("80"); err != nil {
		t.Errorf("SetDestPort() unexpected error: %v", err)
	}
	if r.DestPort != "80" {
		t.Errorf("got %q, want %q", r.DestPort, "80")
	}
}

func TestNATOutboundRule_SetTarget(t *testing.T) {
	var r NATOutboundRule
	if err := r.SetTarget("(self)"); err != nil {
		t.Errorf("SetTarget() unexpected error: %v", err)
	}
	if r.Target != "(self)" {
		t.Errorf("got %q, want %q", r.Target, "(self)")
	}
}

func TestNATOutboundRule_SetTargetIP(t *testing.T) {
	var r NATOutboundRule
	if err := r.SetTargetIP("203.0.113.1"); err != nil {
		t.Errorf("SetTargetIP() unexpected error: %v", err)
	}
	if r.TargetIP != "203.0.113.1" {
		t.Errorf("got %q, want %q", r.TargetIP, "203.0.113.1")
	}
}

func TestNATOutboundRule_SetTargetIPSubnet(t *testing.T) {
	var r NATOutboundRule
	if err := r.SetTargetIPSubnet("24"); err != nil {
		t.Errorf("SetTargetIPSubnet() unexpected error: %v", err)
	}
	if r.TargetIPSubnet != "24" {
		t.Errorf("got %q, want %q", r.TargetIPSubnet, "24")
	}
}

func TestNATOutboundRule_SetNATPort(t *testing.T) {
	var r NATOutboundRule
	if err := r.SetNATPort("1024"); err != nil {
		t.Errorf("SetNATPort() unexpected error: %v", err)
	}
	if r.NATPort != "1024" {
		t.Errorf("got %q, want %q", r.NATPort, "1024")
	}
}

func TestNATOutboundRule_SetSourceHashKey(t *testing.T) {
	var r NATOutboundRule
	if err := r.SetSourceHashKey("0x12345678"); err != nil {
		t.Errorf("SetSourceHashKey() unexpected error: %v", err)
	}
	if r.SourceHashKey != "0x12345678" {
		t.Errorf("got %q, want %q", r.SourceHashKey, "0x12345678")
	}
}

func TestNATOutboundRule_SetDescription(t *testing.T) {
	var r NATOutboundRule
	if err := r.SetDescription("test rule"); err != nil {
		t.Errorf("SetDescription() unexpected error: %v", err)
	}
	if r.Description != "test rule" {
		t.Errorf("got %q, want %q", r.Description, "test rule")
	}
}

func TestNATOutboundRule_SetBooleans(t *testing.T) {
	boolSetters := []struct {
		name   string
		setter func(*NATOutboundRule, bool) error
		getter func(*NATOutboundRule) bool
	}{
		{"SourceNot", (*NATOutboundRule).SetSourceNot, func(r *NATOutboundRule) bool { return r.SourceNot }},
		{"DestNot", (*NATOutboundRule).SetDestNot, func(r *NATOutboundRule) bool { return r.DestNot }},
		{"StaticNATPort", (*NATOutboundRule).SetStaticNATPort, func(r *NATOutboundRule) bool { return r.StaticNATPort }},
		{"NoSync", (*NATOutboundRule).SetNoSync, func(r *NATOutboundRule) bool { return r.NoSync }},
		{"NoNAT", (*NATOutboundRule).SetNoNAT, func(r *NATOutboundRule) bool { return r.NoNAT }},
		{"Disabled", (*NATOutboundRule).SetDisabled, func(r *NATOutboundRule) bool { return r.Disabled }},
	}

	for _, bs := range boolSetters {
		t.Run(bs.name+"_true", func(t *testing.T) {
			var r NATOutboundRule
			if err := bs.setter(&r, true); err != nil {
				t.Errorf("Set%s(true) unexpected error: %v", bs.name, err)
			}
			if !bs.getter(&r) {
				t.Errorf("Set%s(true) got false", bs.name)
			}
		})
		t.Run(bs.name+"_false", func(t *testing.T) {
			var r NATOutboundRule
			if err := bs.setter(&r, false); err != nil {
				t.Errorf("Set%s(false) unexpected error: %v", bs.name, err)
			}
			if bs.getter(&r) {
				t.Errorf("Set%s(false) got true", bs.name)
			}
		})
	}
}

func TestParseNATOutboundRuleKey(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		want    NATOutboundRuleKey
		wantErr bool
	}{
		{"simple", "wan,Auto created rule - LAN to WAN,192.168.5.0/24", NATOutboundRuleKey{"wan", "Auto created rule - LAN to WAN", "192.168.5.0/24"}, false},
		{"ipv6 source", "wan,Auto created rule - localhost to WAN,::1/128", NATOutboundRuleKey{"wan", "Auto created rule - localhost to WAN", "::1/128"}, false},
		{"comma in description", "opt1,Cameras, outbound,192.168.30.0/24", NATOutboundRuleKey{"opt1", "Cameras, outbound", "192.168.30.0/24"}, false},
		{"missing source", "wan,description", NATOutboundRuleKey{}, true},
		{"no commas", "wan", NATOutboundRuleKey{}, true},
		{"empty description", "wan,,192.168.5.0/24", NATOutboundRuleKey{}, true},
		{"empty source", "wan,description,", NATOutboundRuleKey{}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseNATOutboundRuleKey(tt.id)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseNATOutboundRuleKey(%q) error = %v, wantErr %v", tt.id, err, tt.wantErr)
			}

			if got != tt.want {
				t.Errorf("ParseNATOutboundRuleKey(%q) = %+v, want %+v", tt.id, got, tt.want)
			}

			if !tt.wantErr && got.String() != tt.id {
				t.Errorf("String() = %q, want %q", got.String(), tt.id)
			}
		})
	}
}

func TestNATOutboundRules_GetByKeyWithDuplicateDescriptions(t *testing.T) {
	rules := NATOutboundRules{
		{Interface: "wan", Description: "Auto created rule - localhost to WAN", SourceAddress: "127.0.0.0/8", controlID: 3},
		{Interface: "opt1", Description: "Auto created rule - localhost to WAN", SourceAddress: "::1/128", controlID: 5},
		{Interface: "wan", Description: "Auto created rule - localhost to WAN", SourceAddress: "::1/128", controlID: 7},
	}

	id, err := rules.GetControlIDByKey(NATOutboundRuleKey{"wan", "Auto created rule - localhost to WAN", "::1/128"})
	if err != nil {
		t.Fatalf("GetControlIDByKey() error = %v", err)
	}

	if *id != 7 {
		t.Errorf("controlID = %d, want 7", *id)
	}

	if _, err := rules.GetByKey(NATOutboundRuleKey{"lan", "Auto created rule - localhost to WAN", "::1/128"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetByKey() for missing key error = %v, want ErrNotFound", err)
	}
}

func TestNATOutboundRules_CheckKeyChange(t *testing.T) {
	rules := NATOutboundRules{
		{Interface: "wan", Description: "Xbox shared remote play", SourceAddress: "192.168.5.56/32", controlID: 1},
		{Interface: "wan", Description: "Auto created rule - LAN to WAN", SourceAddress: "192.168.5.0/24", controlID: 2},
	}
	xbox := NATOutboundRuleKey{"wan", "Xbox shared remote play", "192.168.5.56/32"}

	tests := []struct {
		name    string
		newKey  NATOutboundRuleKey
		wantErr bool
	}{
		{"unchanged key", xbox, false},
		{"new source", NATOutboundRuleKey{"wan", "Xbox shared remote play", "192.168.5.80/32"}, false},
		{"new description", NATOutboundRuleKey{"wan", "Xbox", "192.168.5.56/32"}, false},
		{"collides with another rule", NATOutboundRuleKey{"wan", "Auto created rule - LAN to WAN", "192.168.5.0/24"}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := rules.CheckKeyChange(xbox, tt.newKey)
			if (err != nil) != tt.wantErr {
				t.Fatalf("CheckKeyChange() error = %v, wantErr %v", err, tt.wantErr)
			}

			if tt.wantErr && !errors.Is(err, ErrClientValidation) {
				t.Errorf("CheckKeyChange() error = %v, want ErrClientValidation", err)
			}
		})
	}
}

func TestParseNATOutboundRuleResponse_PresentEmptyFlags(t *testing.T) {
	resp := natOutboundRuleResponse{
		Interface:     "wan",
		Source:        map[string]any{"network": "192.168.5.56/32"},
		Destination:   map[string]any{"any": ""},
		Target:        "wanip",
		SourcePort:    "",
		StaticNATPort: json.RawMessage(`""`),
		EIMNAT:        json.RawMessage(`""`),
		Description:   "Xbox shared remote play",
	}

	r, err := parseNATOutboundRuleResponse(resp)
	if err != nil {
		t.Fatalf("parseNATOutboundRuleResponse() error = %v", err)
	}

	if !r.StaticNATPort || !r.EIMNAT {
		t.Errorf("StaticNATPort = %v, EIMNAT = %v, want both true for present-empty keys", r.StaticNATPort, r.EIMNAT)
	}

	if r.Disabled || r.NoNAT || r.NoSync {
		t.Errorf("absent flags parsed as set: Disabled = %v, NoNAT = %v, NoSync = %v", r.Disabled, r.NoNAT, r.NoSync)
	}

	if r.SourceAddress != "192.168.5.56/32" || r.Target != "wanip" || r.Protocol != "" {
		t.Errorf("unexpected rule %+v", r)
	}
}

func TestNATOutboundRuleUpdatePHP_PreservesExistingEntry(t *testing.T) {
	req := NATOutboundRule{
		Interface:     "wan",
		SourceAddress: "192.168.5.56/32",
		DestAddress:   "any",
		Target:        "wanip",
		StaticNATPort: true,
		EIMNAT:        true,
		Description:   "Xbox shared remote play",
	}

	php := natOutboundRuleUpdatePHP(req, 1, testSpecialNetworks())

	for _, want := range []string{
		"$rule = config_get_path('nat/outbound/rule/1', array());",
		"$rule['source']['network'] = '192.168.5.56/32';",
		"$rule['target'] = 'wanip';",
		"$rule['staticnatport'] = '';",
		"$rule['eimnat'] = '';",
		"unset($rule['protocol']);",
		"unset($rule['disabled']);",
		"config_set_path('nat/outbound/rule/1', $rule);",
	} {
		if !strings.Contains(php, want) {
			t.Errorf("update PHP missing %q:\n%s", want, php)
		}
	}

	if strings.Contains(php, "$rule = array();") {
		t.Errorf("update PHP must start from the existing entry:\n%s", php)
	}
}

func TestNATOutboundRuleCreatePHP_ClearsFalseFlags(t *testing.T) {
	php := natOutboundRuleCreatePHP(NATOutboundRule{
		Interface:     "wan",
		Protocol:      "udp",
		SourceAddress: "lan",
		DestAddress:   "any",
		DestPort:      "500",
		Description:   "ISAKMP",
	}, testSpecialNetworks())

	for _, want := range []string{
		"$rule = array();",
		"$rule['protocol'] = 'udp';",
		"$rule['source']['network'] = 'lan';",
		"$rule['dstport'] = '500';",
		"unset($rule['eimnat']);",
		"config_set_path('nat/outbound/rule/', $rule);",
	} {
		if !strings.Contains(php, want) {
			t.Errorf("create PHP missing %q:\n%s", want, php)
		}
	}
}
