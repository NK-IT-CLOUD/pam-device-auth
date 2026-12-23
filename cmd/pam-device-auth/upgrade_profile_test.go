package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NK-IT-CLOUD/pam-device-auth/internal/config"
)

func TestLDAPProfileOnly(t *testing.T) {
	for _, tc := range []struct {
		name string
		l    *config.LDAPConfig
		want bool
	}{
		{"no block", nil, false},
		{"no profile", &config.LDAPConfig{}, false},
		{"profile", &config.LDAPConfig{Profile: "ad"}, true},
		{"service groups", &config.LDAPConfig{Profile: "ad", ServiceAccountGroups: []string{"svc"}}, false},
		{"incomplete setup block", &config.LDAPConfig{Profile: "lldap", BaseDN: "dc=example,dc=com"}, false},
	} {
		if got := ldapProfileOnly(tc.l); got != tc.want {
			t.Errorf("%s: %t, want %t", tc.name, got, tc.want)
		}
	}
}

// config.Load must not fill in other ldap fields, or the profile-only case is
// never recognized.
func TestLDAPProfileOnlyAfterLoad(t *testing.T) {
	path := writeConfig(t, `{"issuer_url":"https://sso.example.com","client_id":"ssh","required_role":"ssh-access","ldap":{"profile":"ad"}}`, 0600)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !ldapProfileOnly(cfg.LDAP) {
		t.Errorf("not recognized as profile-only: %+v", cfg.LDAP)
	}
}

// A profile-only block says nothing about service groups. --enable must not
// read it as "no service groups" and drop the key-only tier.
func TestEnableKeepsServiceGroupsWithProfileOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dropin.conf")
	cfg := &config.Config{LDAP: &config.LDAPConfig{Profile: "lldap"}}
	current := renderSshdDropin("/usr/bin/sss_ssh_authorizedkeys", []string{"svc"}, cfg.RootLogin, cfg.BreakGlass())
	legacy := strings.TrimSuffix(current, rootKeyBlock) + legacyRootKeyBlock
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	groups, err := enableServiceGroups(path, "/usr/bin/sss_ssh_authorizedkeys", cfg)
	if err != nil || len(groups) != 1 || groups[0] != "svc" {
		t.Fatalf("groups = %v, err = %v", groups, err)
	}
	if err := os.WriteFile(path, []byte(legacy+"\n# custom\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if groups, err := enableServiceGroups(path, "/usr/bin/sss_ssh_authorizedkeys", cfg); err == nil {
		t.Fatalf("changed drop-in accepted, groups = %v", groups)
	}
}

func TestDeployedProfileProblem(t *testing.T) {
	for _, tc := range []struct {
		name, login, deployed string
		declared, bad         bool
	}{
		{"same", "lldap", "lldap", true, false},
		{"recorded LLDAP still managed", "lldap", "lldap", false, false},
		{"external with explicit profile", "ad", "", true, false},
		{"differs", "lldap", "ad", true, true},
		{"record is stale, managed domain gone", "lldap", "", false, true},
	} {
		if got := deployedProfileProblem(tc.login, tc.deployed, tc.declared); (got != "") != tc.bad {
			t.Errorf("%s: %q, want problem %t", tc.name, got, tc.bad)
		}
	}
}

func TestMigrateHandEditedSchema(t *testing.T) {
	for _, tc := range []struct {
		name, cfg string
		code      int
	}{
		{"explicit profile", `{"ldap":{"profile":"lldap"}}`, 0},
		{"no profile", `{"client_id":"test"}`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.cfg, 0600)
			sssd := filepath.Join(filepath.Dir(path), "sssd.conf")
			if err := os.WriteFile(sssd, []byte("[domain/nkit]\nldap_schema = rfc2307\n"), 0600); err != nil {
				t.Fatal(err)
			}
			var out, diag bytes.Buffer
			if code := runMigrateConfig(path, sssd, &out, &diag); code != tc.code {
				t.Fatalf("exit %d, want %d: %s", code, tc.code, diag.String())
			}
			if !strings.Contains(diag.String(), sssd) {
				t.Errorf("message does not name %s: %q", sssd, diag.String())
			}
			if tc.code != 0 && (!strings.Contains(diag.String(), "every directory login") || !strings.Contains(diag.String(), path)) {
				t.Errorf("the failing upgrade hides the lockout or the config to fix: %q", diag.String())
			}
			if _, err := os.Lstat(config.DirectoryProfilePath(path)); !os.IsNotExist(err) {
				t.Errorf("a record was written from an unknown schema: %v", err)
			}
		})
	}
}

func TestKeepPreviousDropin(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "dropin.conf"), filepath.Join(dir, "previous")
	day := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if kept, err := keepPreviousDropin(src, dst, day); kept != "" || err != nil {
		t.Fatalf("no drop-in: kept %q, err %v", kept, err)
	}
	// A later --enable must not replace the copy that has the hand-written rules.
	var copies []string
	for i, content := range []string{"AllowGroups ops\n", "rendered\n"} {
		if err := os.WriteFile(src, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		kept, err := keepPreviousDropin(src, dst, day.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		copies = append(copies, kept)
	}
	for i, want := range []string{"AllowGroups ops\n", "rendered\n"} {
		if data, err := os.ReadFile(copies[i]); err != nil || string(data) != want {
			t.Errorf("copy %s = %q, err %v", copies[i], data, err)
		}
	}
	if kept, err := keepPreviousDropin(src, filepath.Join(dir, "missing", "previous"), day); kept != "" || err == nil {
		t.Fatalf("failed copy reported as %q, err %v", kept, err)
	}
}

// Following the message for a stale record must lead to a working login.
func TestStaleRecordAdvice(t *testing.T) {
	path := writeConfig(t, `{"ldap":{"profile":"ad"}}`, 0600)
	record := config.DirectoryProfilePath(path)
	if err := os.WriteFile(record, []byte("lldap\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	if code := runMigrateConfig(path, filepath.Join(filepath.Dir(path), "sssd.conf"), &out, &diag); code != 0 {
		t.Fatalf("exit %d: %s", code, diag.String())
	}
	if !strings.Contains(diag.String(), "remove "+record) {
		t.Errorf("warning does not name the stale record: %q", diag.String())
	}
	if got := deployedProfileProblem("lldap", "", false); !strings.Contains(got, "remove "+config.DirectoryProfilePath(config.DefaultConfigPath)) {
		t.Errorf("--check does not name the stale record: %q", got)
	}
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	if p, err := config.LoadLDAPProfile(path); p != "ad" || err != nil {
		t.Errorf("after the advice: profile %q, err %v", p, err)
	}
}

func TestDropinServiceGroupsEqualsForm(t *testing.T) {
	for _, line := range []string{"Match Group=svc", "Match Group = svc", "Match Group svc"} {
		groups, ok := dropinServiceGroups(line + "\n")
		if !ok || len(groups) != 1 || groups[0] != "svc" {
			t.Errorf("%q: groups %v, ok %t", line, groups, ok)
		}
	}
}

// The new helper is already unpacked when the migration fails, so the message
// has to mention the lockout there too.
func TestFailedMigrationWarnsAboutLockout(t *testing.T) {
	path := writeConfig(t, `{"ldap":{"profile":"AD"}}`, 0600)
	var out, diag bytes.Buffer
	if code := runMigrateConfig(path, filepath.Join(filepath.Dir(path), "sssd.conf"), &out, &diag); code != 1 {
		t.Fatalf("exit %d, want 1: %s", code, diag.String())
	}
	if !strings.HasPrefix(diag.String(), "FAIL: ") || !strings.Contains(diag.String(), "every directory login is denied") {
		t.Errorf("message hides the lockout: %q", diag.String())
	}
}

func TestProfileOnlyNote(t *testing.T) {
	if got := profileOnlyNote("ad"); !strings.Contains(got, "adUserAccountControl") || !strings.Contains(got, "account state") {
		t.Errorf("AD note does not mention the unchecked account state: %q", got)
	}
	if got := profileOnlyNote("lldap"); strings.Contains(got, "account state") {
		t.Errorf("LLDAP has no account state: %q", got)
	}
}
