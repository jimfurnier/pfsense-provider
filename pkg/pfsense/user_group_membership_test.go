package pfsense

import (
	"strings"
	"testing"
)

func TestUserSetGroupsPHP(t *testing.T) {
	if got := userSetGroupsPHP(nil); got != "" {
		t.Errorf("nil groups must leave memberships unchanged, got %q", got)
	}

	if got := userSetGroupsPHP([]string{}); got != "local_user_set_groups($current_user, array());" {
		t.Errorf("empty groups must remove all memberships, got %q", got)
	}

	if got := userSetGroupsPHP([]string{"admins", "o'brien"}); got != `local_user_set_groups($current_user, array('admins','o\'brien'));` {
		t.Errorf("unexpected PHP %q", got)
	}
}

func TestGroupMembersPHP(t *testing.T) {
	if got := groupMembersPHP(nil); got != "" {
		t.Errorf("nil members must leave the membership unchanged, got %q", got)
	}

	if got := groupMembersPHP([]string{}); got != "unset($group['member']);" {
		t.Errorf("empty members must remove all members, got %q", got)
	}

	got := groupMembersPHP([]string{"jfurnier", "tempFurnier"})
	for _, want := range []string{"if ($u['name'] == 'jfurnier')", "if ($u['name'] == 'tempFurnier')", "$group['member'] = $member_uids;"} {
		if !strings.Contains(got, want) {
			t.Errorf("members PHP missing %q:\n%s", want, got)
		}
	}
}

func TestGroupDescriptionPHP(t *testing.T) {
	got := groupDescriptionPHP("System Administrators")
	if !strings.Contains(got, "$group['description'] = 'System Administrators';") || !strings.Contains(got, "unset($group['descr']);") {
		t.Errorf("unexpected description PHP %q", got)
	}
}
