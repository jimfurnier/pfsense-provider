package pfsense

import (
	"strings"
	"testing"
)

func TestParseDynamicDNSResponse_Enable(t *testing.T) {
	if got := parseDynamicDNSResponse(dynamicDNSResponse{Enable: "on"}); got.Disabled {
		t.Errorf("entry with enable set parsed as disabled")
	}

	if got := parseDynamicDNSResponse(dynamicDNSResponse{}); !got.Disabled {
		t.Errorf("entry without enable parsed as enabled")
	}
}

func TestDynamicDNSUpdatePHP_PreservesExistingEntry(t *testing.T) {
	php := dynamicDNSUpdatePHP(DynamicDNS{Type: "dyndns-custom", Interface: "wan", Host: "example.dyndns.org"}, 1)

	for _, want := range []string{
		"$item = config_get_path('dyndnses/dyndns/1', array());",
		"$item['host'] = 'example.dyndns.org';",
		"$item['enable'] = '';",
		"unset($item['wildcard']);",
		"config_set_path('dyndnses/dyndns/1', $item);",
	} {
		if !strings.Contains(php, want) {
			t.Errorf("update PHP missing %q:\n%s", want, php)
		}
	}

	if strings.Contains(php, "$item = array();") {
		t.Errorf("update PHP must start from the existing entry:\n%s", php)
	}
}

func TestDynamicDNSCreatePHP_Disabled(t *testing.T) {
	php := dynamicDNSCreatePHP(DynamicDNS{Type: "dyndns-custom", Interface: "wan", Disabled: true, Wildcard: true})

	for _, want := range []string{
		"$item = array();",
		"unset($item['enable']);",
		"$item['wildcard'] = '';",
		"$items[] = $item;",
	} {
		if !strings.Contains(php, want) {
			t.Errorf("create PHP missing %q:\n%s", want, php)
		}
	}
}
