package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The package guards treat any uncommented reference as a use of the module.
func TestPamStackUsesModule(t *testing.T) {
	for stack, want := range map[string]bool{
		"auth       required     pam_device_auth.so\naccount    required     pam_device_auth.so\n": true,
		"@include common-auth\n": false,
		"# auth required pam_device_auth.so\n@include common-auth\n": false,
		"   #auth required pam_device_auth.so\n":                     false,
		"auth required pam_unix.so # was: pam_device_auth.so\n":      false,
		"# note\nauth required pam_device_auth.so # OIDC\n":          true,
		"auth required /usr/lib/security/pam_device_auth.so\n":       true,
		"": false,
	} {
		if got := pamStackUsesModule([]byte(stack)); got != want {
			t.Errorf("pamStackUsesModule(%q) = %v, want %v", stack, got, want)
		}
	}
}

func TestIsEnabledRequiresBothPAMPhases(t *testing.T) {
	old := sshdPAMPath
	t.Cleanup(func() { sshdPAMPath = old })
	sshdPAMPath = filepath.Join(t.TempDir(), "sshd")
	const auth = "auth required pam_device_auth.so\n"
	const account = "account required pam_device_auth.so\n"
	for _, c := range []struct {
		name, stack string
		want        bool
	}{
		{"auth only", auth, false},
		{"account only", account, false},
		{"commented", auth + "# " + account, false},
		{"optional", auth + "account optional pam_device_auth.so\n", false},
		{"argument", auth + "account required pam_exec.so pam_device_auth.so\n", false},
		{"similar name", auth + "account required pam_device_auth.so.other\n", false},
		{"both", auth + account, true},
		{"absolute path", auth + "account requisite /usr/lib/security/pam_device_auth.so # gate\n", true},
	} {
		if err := os.WriteFile(sshdPAMPath, []byte(c.stack), 0600); err != nil {
			t.Fatal(err)
		}
		if got := isEnabled(); got != c.want {
			t.Errorf("%s: enabled=%t, want %t", c.name, got, c.want)
		}
	}
}
