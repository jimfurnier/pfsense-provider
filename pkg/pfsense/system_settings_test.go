package pfsense

import (
	"encoding/json"
	"testing"
)

func TestParseSystemGeneralResponse_WebGUIFields(t *testing.T) {
	var resp systemGeneralResponse
	if err := json.Unmarshal([]byte(`{
		"hostname": "pfSense", "domain": "home.example", "timezone": "Etc/UTC", "language": "en_US",
		"webgui": {"webguihostnamemenu": "hostonly"},
		"login_message": "Authorized use only", "requirefirewallinterface": "yes"
	}`), &resp); err != nil {
		t.Fatal(err)
	}

	sg, err := parseSystemGeneralResponse(resp)
	if err != nil {
		t.Fatal(err)
	}

	if sg.HostnameInMenu != "hostonly" || sg.LoginMessage != "Authorized use only" || !sg.RequireFirewallInterface {
		t.Errorf("unexpected settings %+v", sg)
	}
}

func TestSystemGeneralFormValues_WebGUIFields(t *testing.T) {
	values := systemGeneralFormValues(SystemGeneral{HostnameInMenu: "fqdn", RequireFirewallInterface: true, LoginMessage: "hello"})

	for field, want := range map[string]string{
		"webguihostnamemenu":       "fqdn",
		"requirefirewallinterface": "yes",
		"login_message":            "hello",
	} {
		if got := values.Get(field); got != want {
			t.Errorf("form field %q = %q, want %q", field, got, want)
		}
	}

	if values.Has("hostname_in_menu") {
		t.Errorf("form posts stale hostname_in_menu field")
	}

	values = systemGeneralFormValues(SystemGeneral{HostnameInMenu: "none"})
	if values.Has("webguihostnamemenu") || values.Has("requirefirewallinterface") {
		t.Errorf("defaults posted as set: %v", values)
	}

	if !values.Has("login_message") || values.Get("login_message") != "" {
		t.Errorf("an empty login message must be posted to clear it")
	}
}

func TestAdvancedFirewall_StatePolicyAndFlags(t *testing.T) {
	var resp advancedFirewallResponse
	if err := json.Unmarshal([]byte(`{
		"statepolicy": "if-bound", "disable_auto_floating_states": "", "enableethfilter": null,
		"allow_nat64_prefix_override": "", "sctpfirsttimeout": "120"
	}`), &resp); err != nil {
		t.Fatal(err)
	}

	a, err := parseAdvancedFirewallResponse(resp)
	if err != nil {
		t.Fatal(err)
	}

	if a.StatePolicy != "if-bound" || !a.DisableAutoFloatingStates || a.EnableEthernetFilter || !a.AllowNAT64PrefixOverride || a.SCTPFirstTimeout != 120 {
		t.Errorf("unexpected settings %+v", a)
	}

	values := advancedFirewallFormValues(a)
	for field, want := range map[string]string{
		"statepolicy":                  "if-bound",
		"disable_auto_floating_states": "yes",
		"allow_nat64_prefix_override":  "yes",
		"sctpfirsttimeout":             "120",
	} {
		if got := values.Get(field); got != want {
			t.Errorf("form field %q = %q, want %q", field, got, want)
		}
	}

	if values.Has("enableethfilter") || values.Has("sctpclosedtimeout") {
		t.Errorf("unset fields posted: %v", values)
	}

	// pfSense always saves the posted state policy, so the default must be posted too.
	if values := advancedFirewallFormValues(AdvancedFirewall{}); !values.Has("statepolicy") {
		t.Errorf("statepolicy must always be posted")
	}
}

func TestAdvancedMisc_FailoverAndIPsecMB(t *testing.T) {
	values := advancedMiscFormValues(AdvancedMisc{KeepFailoverStates: true, RemoveFailoverStatesDefault: "policy", IPsecMB: true})
	for field, want := range map[string]string{
		"keep_failover_states":           "yes",
		"remove_failover_states_default": "policy",
		"ipsec_mb":                       "yes",
	} {
		if got := values.Get(field); got != want {
			t.Errorf("form field %q = %q, want %q", field, got, want)
		}
	}

	values = advancedMiscFormValues(AdvancedMisc{})
	for _, field := range []string{"keep_failover_states", "remove_failover_states_default", "ipsec_mb"} {
		if values.Has(field) {
			t.Errorf("unset field %q posted", field)
		}
	}
}

func TestAdvancedMisc_HardwareOptions(t *testing.T) {
	var a AdvancedMisc
	if err := a.SetCryptoHardware("qat"); err != nil {
		t.Errorf("qat rejected: %v", err)
	}

	if err := a.SetHardDiskStandby("7.5"); err != nil {
		t.Errorf("standby 7.5 rejected: %v", err)
	}

	if err := a.SetHardDiskStandby("241"); err == nil {
		t.Errorf("legacy standby code 241 accepted")
	}
}
