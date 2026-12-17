package pfsense

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

// ipsecMobileClientPageFields are the form fields on vpn_ipsec_mobile.php
// (pfSense 26.07), without the [] suffix of multi-selects.
var ipsecMobileClientPageFields = []string{
	"enable", "user_source", "group_source", "auth_groups", "radiusaccounting",
	"pool_enable", "pool_address", "pool_netbits", "pool_enable_v6", "pool_address_v6", "pool_netbits_v6",
	"radius_ip_priority_enable", "radius_advanced", "radius_retransmit_base", "radius_retransmit_timeout",
	"radius_retransmit_tries", "radius_sockets", "net_list_enable", "save_passwd_enable",
	"dns_domain_enable", "dns_domain", "dns_split_enable", "dns_split",
	"dns_server_enable", "dns_server1", "dns_server2", "dns_server3", "dns_server4",
	"wins_server_enable", "wins_server1", "wins_server2",
	"pfs_group_enable", "pfs_group", "login_banner_enable", "login_banner",
}

func TestIPsecMobileClientFormValues_PostsEveryPageField(t *testing.T) {
	values := ipsecMobileClientFormValues(IPsecMobileClient{
		Enable: true, UserSource: []string{"Local Database"}, GroupSource: true, AuthGroups: []string{"admins"},
		RadiusAccounting: true, RadiusIPPriority: true,
		PoolAddress: "192.168.88.0", PoolNetbits: "24", PoolAddressV6: "fd00::", PoolNetbitsV6: "120",
		RadiusRetransmitBase: "1.4", RadiusRetransmitTimeout: "2", RadiusRetransmitTries: "3", RadiusSockets: "4",
		NetList: true, SavePasswd: true, DNSDomain: "home.example", DNSSplit: "example.com",
		DNSServer1: "192.0.2.1", DNSServer2: "192.0.2.2", DNSServer3: "192.0.2.3", DNSServer4: "192.0.2.4",
		WINSServer1: "192.0.2.5", WINSServer2: "192.0.2.6", PFSGroup: "14", LoginBanner: "hello",
	})

	posted := []string{}
	for field := range values {
		if field != "save" {
			posted = append(posted, strings.TrimSuffix(field, "[]"))
		}
	}

	want := append([]string(nil), ipsecMobileClientPageFields...)
	sort.Strings(posted)
	sort.Strings(want)

	if strings.Join(posted, ",") != strings.Join(want, ",") {
		t.Errorf("posted fields differ from the page fields\n got: %v\nwant: %v", posted, want)
	}
}

func TestIPsecMobileClientFormValues_DisabledSettings(t *testing.T) {
	values := ipsecMobileClientFormValues(IPsecMobileClient{UserSource: []string{"Local Database"}, AuthGroups: []string{"admins"}})

	for _, field := range []string{
		"enable", "group_source", "auth_groups[]", "radiusaccounting", "pool_enable", "pool_enable_v6", "radius_advanced",
		"net_list_enable", "save_passwd_enable", "dns_domain_enable", "dns_split_enable", "dns_server_enable",
		"wins_server_enable", "pfs_group_enable", "login_banner_enable",
	} {
		if values.Has(field) {
			t.Errorf("disabled setting %q posted", field)
		}
	}

	if got := values["user_source[]"]; len(got) != 1 || got[0] != "Local Database" {
		t.Errorf("user_source[] = %v", got)
	}
}

func TestParseIPsecMobileClientResponse(t *testing.T) {
	var resp ipsecMobileClientResponse
	if err := json.Unmarshal([]byte(`{
		"enable": true, "user_source": "Local Database,RADIUS", "group_source": false, "auth_groups": "",
		"radiusaccounting": false, "pool_address": "192.168.88.0", "pool_netbits": "24", "net_list": true,
		"dns_domain": "home.example", "dns_server1": "192.0.2.1", "pfs_group": ""
	}`), &resp); err != nil {
		t.Fatal(err)
	}

	c := parseIPsecMobileClientResponse(resp)
	if !c.Enable || len(c.UserSource) != 2 || c.UserSource[1] != "RADIUS" || len(c.AuthGroups) != 0 ||
		c.PoolNetbits != "24" || !c.NetList || c.DNSServer1 != "192.0.2.1" || c.PFSGroup != "" {
		t.Errorf("unexpected settings %+v", c)
	}
}

func TestIPsecMobileKeys(t *testing.T) {
	var resp []ipsecMobileKeyResponse
	if err := json.Unmarshal([]byte(`[
		{"controlID": 0, "ident": "a@example.com", "type": "EAP", "pre-shared-key": "x", "ident_type": "none"},
		{"controlID": 2, "ident": "b@example.com", "type": "PSK", "pre-shared-key": "y", "ident_type": "email", "pool_address": "10.0.0.0", "pool_netbits": "24"}
	]`), &resp); err != nil {
		t.Fatal(err)
	}

	keys := IPsecMobileKeys{}
	for _, r := range resp {
		keys = append(keys, parseIPsecMobileKeyResponse(r))
	}

	k, err := keys.GetByIdent("b@example.com")
	if err != nil {
		t.Fatal(err)
	}

	if k.controlID != 2 || k.PSK != "y" || k.PoolNetbits != "24" {
		t.Errorf("unexpected key %+v", k)
	}

	if _, err := keys.GetByIdent("missing"); err == nil {
		t.Errorf("missing identifier found")
	}

	values := ipsecMobileKeyFormValues(*k)
	for field, want := range map[string]string{"ident": "b@example.com", "type": "PSK", "psk": "y", "ident_type": "email", "pool_address": "10.0.0.0", "pool_netbits": "24", "dns_address": ""} {
		if got := values.Get(field); got != want || !values.Has(field) {
			t.Errorf("form field %q = %q, want %q", field, got, want)
		}
	}
}
