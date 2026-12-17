package pfsense

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNATPortForward_SetInterface(t *testing.T) {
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
			var r NATPortForward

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

func TestNATPortForward_SetIPProtocol(t *testing.T) {
	tests := []struct {
		name    string
		ipp     string
		wantErr bool
	}{
		{"inet", "inet", false},
		{"inet6", "inet6", false},
		{"inet46", "inet46", false},
		{"invalid", "invalid", true},
		{"empty", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r NATPortForward

			err := r.SetIPProtocol(tt.ipp)
			if (err != nil) != tt.wantErr {
				t.Errorf("SetIPProtocol(%q) error = %v, wantErr %v", tt.ipp, err, tt.wantErr)
			}

			if err == nil && r.IPProtocol != tt.ipp {
				t.Errorf("SetIPProtocol(%q) got %q", tt.ipp, r.IPProtocol)
			}
		})
	}
}

func TestNATPortForward_SetProtocol(t *testing.T) {
	tests := []struct {
		name    string
		proto   string
		wantErr bool
	}{
		{"tcp", "tcp", false},
		{"udp", "udp", false},
		{"tcp_udp", "tcp/udp", false},
		{"icmp", "icmp", false},
		{"any", "any", true},
		{"invalid", "invalid", true},
		{"empty", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r NATPortForward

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

func TestNATPortForward_SetTarget(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		wantErr bool
	}{
		{"ip", "10.0.1.100", false},
		{"empty", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r NATPortForward

			err := r.SetTarget(tt.target)
			if (err != nil) != tt.wantErr {
				t.Errorf("SetTarget(%q) error = %v, wantErr %v", tt.target, err, tt.wantErr)
			}

			if err == nil && r.Target != tt.target {
				t.Errorf("SetTarget(%q) got %q", tt.target, r.Target)
			}
		})
	}
}

func TestNATPortForward_SetNATReflection(t *testing.T) {
	tests := []struct {
		name    string
		mode    string
		wantErr bool
	}{
		{"empty_default", "", false},
		{"enable", "enable", false},
		{"disable", "disable", false},
		{"purenat", "purenat", false},
		{"invalid", "invalid", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r NATPortForward

			err := r.SetNATReflection(tt.mode)
			if (err != nil) != tt.wantErr {
				t.Errorf("SetNATReflection(%q) error = %v, wantErr %v", tt.mode, err, tt.wantErr)
			}

			if err == nil && r.NATReflection != tt.mode {
				t.Errorf("SetNATReflection(%q) got %q", tt.mode, r.NATReflection)
			}
		})
	}
}

func TestNATPortForward_SetAssociatedRuleID(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		wantErr bool
	}{
		{"pass", "pass", false},
		{"empty", "", false},
		{"linked rule", "nat_66e795d46b1556.67448696", false},
		{"invalid", "block", true},
		{"bare prefix", "nat_", true},
		{"quote", "nat_x'y", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r NATPortForward

			err := r.SetAssociatedRuleID(tt.id)
			if (err != nil) != tt.wantErr {
				t.Errorf("SetAssociatedRuleID(%q) error = %v, wantErr %v", tt.id, err, tt.wantErr)
			}

			if err == nil && r.AssociatedRuleID != tt.id {
				t.Errorf("SetAssociatedRuleID(%q) got %q", tt.id, r.AssociatedRuleID)
			}
		})
	}
}

func TestParseNATPortForwardResponse(t *testing.T) {
	resp := natPortForwardResponse{
		Interface:  "wan",
		IPProtocol: "inet",
		Protocol:   "tcp",
		Source:     map[string]any{"any": ""},
		Destination: map[string]any{
			"network": "wanip",
			"port":    "8080",
		},
		Target:           "10.0.1.50",
		LocalPort:        "80",
		Description:      "Web Server Forward",
		NATReflection:    "enable",
		AssociatedRuleID: "pass",
		ControlID:        3,
	}

	r, err := parseNATPortForwardResponse(resp)
	if err != nil {
		t.Fatalf("parseNATPortForwardResponse() error = %v", err)
	}

	if r.Interface != "wan" {
		t.Errorf("Interface = %q, want %q", r.Interface, "wan")
	}

	if r.IPProtocol != "inet" {
		t.Errorf("IPProtocol = %q, want %q", r.IPProtocol, "inet")
	}

	if r.Protocol != "tcp" {
		t.Errorf("Protocol = %q, want %q", r.Protocol, "tcp")
	}

	if r.SourceAddress != "any" {
		t.Errorf("SourceAddress = %q, want %q", r.SourceAddress, "any")
	}

	if r.DestAddress != "wanip" {
		t.Errorf("DestAddress = %q, want %q", r.DestAddress, "wanip")
	}

	if r.DestPort != "8080" {
		t.Errorf("DestPort = %q, want %q", r.DestPort, "8080")
	}

	if r.Target != "10.0.1.50" {
		t.Errorf("Target = %q, want %q", r.Target, "10.0.1.50")
	}

	if r.LocalPort != "80" {
		t.Errorf("LocalPort = %q, want %q", r.LocalPort, "80")
	}

	if r.Description != "Web Server Forward" {
		t.Errorf("Description = %q, want %q", r.Description, "Web Server Forward")
	}

	if r.Disabled {
		t.Error("Disabled = true, want false")
	}

	if r.NATReflection != "enable" {
		t.Errorf("NATReflection = %q, want %q", r.NATReflection, "enable")
	}

	if r.AssociatedRuleID != "pass" {
		t.Errorf("AssociatedRuleID = %q, want %q", r.AssociatedRuleID, "pass")
	}

	if r.controlID != 3 {
		t.Errorf("controlID = %d, want 3", r.controlID)
	}
}

func TestParseNATPortForwardResponse_Disabled(t *testing.T) {
	resp := natPortForwardResponse{
		Interface:  "wan",
		IPProtocol: "inet",
		Protocol:   "tcp",
		Source:     map[string]any{"any": ""},
		Destination: map[string]any{
			"address": "203.0.113.1",
			"port":    "443",
		},
		Target:    "10.0.1.50",
		LocalPort: "443",
		// pfSense stores flags as present-but-empty values.
		Disabled: json.RawMessage(`""`),
		NoRDR:    json.RawMessage(`""`),
	}

	r, err := parseNATPortForwardResponse(resp)
	if err != nil {
		t.Fatalf("parseNATPortForwardResponse() error = %v", err)
	}

	if !r.Disabled {
		t.Error("Disabled = false, want true")
	}

	if !r.NoRDR {
		t.Error("NoRDR = false, want true")
	}
}

func TestParseNATPortForwardResponse_SourceWithNot(t *testing.T) {
	resp := natPortForwardResponse{
		Interface:  "wan",
		IPProtocol: "inet",
		Protocol:   "tcp",
		Source: map[string]any{
			"address": "192.168.1.0/24",
			"not":     "",
		},
		Destination: map[string]any{
			"any": "",
		},
		Target: "10.0.1.1",
	}

	r, err := parseNATPortForwardResponse(resp)
	if err != nil {
		t.Fatalf("parseNATPortForwardResponse() error = %v", err)
	}

	if !r.SourceNot {
		t.Error("SourceNot = false, want true")
	}

	if r.SourceAddress != "192.168.1.0/24" {
		t.Errorf("SourceAddress = %q, want %q", r.SourceAddress, "192.168.1.0/24")
	}
}

func TestNATPortForwards_GetByDescription(t *testing.T) {
	rules := NATPortForwards{
		{Description: "rule1", Interface: "wan", Target: "10.0.1.1"},
		{Description: "rule2", Interface: "lan", Target: "10.0.1.2"},
	}

	r, err := rules.GetByDescription("rule2")
	if err != nil {
		t.Fatalf("GetByDescription() error = %v", err)
	}

	if r.Target != "10.0.1.2" {
		t.Errorf("Target = %q, want %q", r.Target, "10.0.1.2")
	}

	_, err = rules.GetByDescription("nonexistent")
	if err == nil {
		t.Fatal("GetByDescription() expected error for nonexistent description")
	}
}

func TestNATPortForwards_GetControlIDByDescription(t *testing.T) {
	rules := NATPortForwards{
		{Description: "rule1", controlID: 0},
		{Description: "rule2", controlID: 7},
	}

	cid, err := rules.GetControlIDByDescription("rule2")
	if err != nil {
		t.Fatalf("GetControlIDByDescription() error = %v", err)
	}

	if *cid != 7 {
		t.Errorf("controlID = %d, want 7", *cid)
	}

	_, err = rules.GetControlIDByDescription("nonexistent")
	if err == nil {
		t.Fatal("GetControlIDByDescription() expected error for nonexistent description")
	}
}

func TestNATPortForwardPHPSource(t *testing.T) {
	tests := []struct {
		name     string
		req      NATPortForward
		contains []string
	}{
		{
			"any",
			NATPortForward{SourceAddress: "any"},
			[]string{"$rule['source']['any']"},
		},
		{
			"cidr",
			NATPortForward{SourceAddress: "10.0.0.0/24"},
			[]string{"$rule['source']['address'] = '10.0.0.0/24'"},
		},
		{
			"single_ip",
			NATPortForward{SourceAddress: "10.0.0.1"},
			[]string{"$rule['source']['address'] = '10.0.0.1'"},
		},
		{
			"special_wanip",
			NATPortForward{SourceAddress: "wanip"},
			[]string{"$rule['source']['network'] = 'wanip'"},
		},
		{
			"with_not",
			NATPortForward{SourceAddress: "any", SourceNot: true},
			[]string{"$rule['source']['not']", "$rule['source']['any']"},
		},
		{
			"with_port",
			NATPortForward{SourceAddress: "any", SourcePort: "8080"},
			[]string{"$rule['source']['port'] = '8080'"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := natPortForwardPHPSource(tt.req, nil)
			for _, substr := range tt.contains {
				if !containsStr(result, substr) {
					t.Errorf("natPortForwardPHPSource() = %q, missing %q", result, substr)
				}
			}
		})
	}
}

func TestNATPortForwardPHPDest(t *testing.T) {
	tests := []struct {
		name     string
		req      NATPortForward
		contains []string
	}{
		{
			"any",
			NATPortForward{DestAddress: "any"},
			[]string{"$rule['destination']['any']"},
		},
		{
			"special_wanip",
			NATPortForward{DestAddress: "wanip"},
			[]string{"$rule['destination']['network'] = 'wanip'"},
		},
		{
			"with_port",
			NATPortForward{DestAddress: "any", DestPort: "443"},
			[]string{"$rule['destination']['port'] = '443'"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := natPortForwardPHPDest(tt.req, nil)
			for _, substr := range tt.contains {
				if !containsStr(result, substr) {
					t.Errorf("natPortForwardPHPDest() = %q, missing %q", result, substr)
				}
			}
		})
	}
}

func containsStr(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsSubstring(s, substr))
}

func containsSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}

	return false
}

func TestNATPortForwardUpdatePHP_PreservesExistingEntry(t *testing.T) {
	req := NATPortForward{
		Interface:        "wan",
		IPProtocol:       "inet",
		Protocol:         "tcp",
		SourceAddress:    "any",
		DestAddress:      "wanip",
		DestPort:         "32400",
		Target:           "192.168.5.50",
		LocalPort:        "32400",
		Description:      "Plex",
		NATReflection:    "purenat",
		AssociatedRuleID: "nat_66e795d46b1556.67448696",
	}

	php := natPortForwardUpdatePHP(req, 2, testSpecialNetworks())

	for _, want := range []string{
		"$rule = config_get_path('nat/rule/2', array());",
		"$rule['destination']['network'] = 'wanip';",
		"$rule['natreflection'] = 'purenat';",
		"$rule['associated-rule-id'] = 'nat_66e795d46b1556.67448696';",
		"unset($rule['disabled']);",
		"unset($rule['nordr']);",
		"$old_assoc = (string)($rule['associated-rule-id'] ?? '');",
		"delete_id($old_assoc, false);",
		"$fid = get_id($assoc, $filter_rules);",
		"add_filter_rules([$f], $fid, true);",
		"config_set_path('nat/rule/2', $rule);",
	} {
		if !strings.Contains(php, want) {
			t.Errorf("update PHP missing %q:\n%s", want, php)
		}
	}

	if strings.Contains(php, "$rule = array();") {
		t.Errorf("update PHP must start from the existing entry:\n%s", php)
	}
}

func TestNATPortForwardCreatePHP_FlagsAndEmptyOptional(t *testing.T) {
	req := NATPortForward{
		Interface:     "lan",
		IPProtocol:    "inet",
		Protocol:      "tcp/udp",
		SourceAddress: "Restricted",
		DestAddress:   "192.168.5.53",
		DestNot:       true,
		DestPort:      "53",
		Target:        "192.168.5.53",
		LocalPort:     "53",
		Description:   "Force DNS",
		Disabled:      true,
	}

	php := natPortForwardCreatePHP(req, testSpecialNetworks())

	for _, want := range []string{
		"$rule = array();",
		"$rule['source']['address'] = 'Restricted';",
		"$rule['destination']['not'] = '';",
		"$rule['destination']['address'] = '192.168.5.53';",
		"$rule['disabled'] = '';",
		"unset($rule['associated-rule-id']);",
		"config_set_path('nat/rule/', $rule);",
	} {
		if !strings.Contains(php, want) {
			t.Errorf("create PHP missing %q:\n%s", want, php)
		}
	}
}

func TestNATPortForwardUpdatePHP_LinkedRuleBeforeSave(t *testing.T) {
	php := natPortForwardUpdatePHP(NATPortForward{
		Interface: "wan", IPProtocol: "inet", Protocol: "tcp", SourceAddress: "any",
		DestAddress: "wanip", DestPort: "443", Target: "192.168.5.69", LocalPort: "443",
		Description: "HTTPS", AssociatedRuleID: "nat_6763682d1712b4.09252019",
	}, 4, testSpecialNetworks())

	// The stored link must be read before the managed fields overwrite it, and
	// the linked rule must be updated before the entry is written back.
	oldAssoc := strings.Index(php, "$old_assoc = ")
	fields := strings.Index(php, "$rule['interface'] = 'wan';")
	linked := strings.Index(php, "add_filter_rules(")
	save := strings.Index(php, "config_set_path('nat/rule/4', $rule);")

	inOrder := oldAssoc >= 0 && oldAssoc < fields && fields < linked && linked < save
	if !inOrder {
		t.Errorf("unexpected statement order (old link %d, fields %d, linked rule %d, save %d):\n%s", oldAssoc, fields, linked, save, php)
	}
}

func TestNATPortForwardDeletePHP_RemovesLinkedRule(t *testing.T) {
	php := natPortForwardDeletePHP(3, "Plex")

	for _, want := range []string{
		"$assoc = (string)config_get_path('nat/rule/3/associated-rule-id', '');",
		"config_del_path('nat/rule/3');",
		"if (strpos($assoc, 'nat_') === 0) { delete_id($assoc, false); }",
	} {
		if !strings.Contains(php, want) {
			t.Errorf("delete PHP missing %q:\n%s", want, php)
		}
	}
}

func TestNATPortForwardPHPSource_ExactSpecialNetworks(t *testing.T) {
	for addr, want := range map[string]string{
		"opt5":       "$rule['source']['network'] = 'opt5';",
		"vpnnet":     "$rule['source']['address'] = 'vpnnet';",
		"Restricted": "$rule['source']['address'] = 'Restricted';",
	} {
		got := natPortForwardPHPSource(NATPortForward{SourceAddress: addr}, testSpecialNetworks())
		if !strings.Contains(got, want) {
			t.Errorf("source %q = %q, want %q", addr, got, want)
		}
	}
}

func TestParseNATOneToOneResponse_PresentEmptyDisabled(t *testing.T) {
	r, err := parseNATOneToOneResponse(natOneToOneResponse{
		Interface:   "wan",
		Source:      map[string]any{"address": "192.168.5.10"},
		Destination: map[string]any{"any": ""},
		External:    "203.0.113.10",
		Disabled:    json.RawMessage(`""`),
		NoBinat:     json.RawMessage(`""`),
	})
	if err != nil {
		t.Fatalf("parseNATOneToOneResponse() error = %v", err)
	}

	if !r.Disabled || !r.NoBinat {
		t.Errorf("Disabled = %v, NoBinat = %v, want both true for present-empty keys", r.Disabled, r.NoBinat)
	}
}
