package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NK-IT-CLOUD/pam-device-auth/internal/config"
	"github.com/NK-IT-CLOUD/pam-device-auth/internal/logger"
)

// Simulate the InfoPipe at its process boundary. Two successful, independent
// busctl calls can outlive the PAM deadline. Only one snapshot is available.
func TestRunPamAcctADSnapshot(t *testing.T) {
	stubBreakGlassHost(t, false)
	stubLDAPProfile(t, config.LDAPProfileAD, nil)
	origLogger, origLoad := newAcctLogger, loadBreakGlass
	t.Cleanup(func() { newAcctLogger, loadBreakGlass = origLogger, origLoad })
	dir := t.TempDir()
	logPath := filepath.Join(dir, "pda.log")
	newAcctLogger = func(string, bool) (*logger.Logger, error) { return logger.NewLogger(logPath, false) }
	loadBreakGlass = func(string) (config.BreakGlass, error) { return config.BreakGlass{}, nil }
	const script = `#!/bin/sh
set -eu
case "$*" in
  *"GetUserAttr sas svc 3 clients adUserAccountControl adAccountExpires") ;;
  *) exit 2 ;;
esac
set -C
: > "$SEEN"
printf '%s\n' "$REPLY"
`
	if err := os.WriteFile(filepath.Join(dir, "busctl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("PAM_USER", "svc")
	t.Setenv("PAM_RHOST", "198.51.100.11")

	const active = `"adUserAccountControl":{"type":"as","data":["512"]},"adAccountExpires":{"type":"as","data":["0"]}`
	const pinned = `"clients":{"type":"as","data":["198.51.100.0/24"]}`
	for _, tc := range []struct {
		name, attrs string
		want        int
	}{
		{"matching IP", active + "," + pinned, 0},
		{"unrestricted", active, 0},
		{"wrong IP", active + "," + strings.Replace(pinned, "198.51.100.0", "192.0.2.0", 1), 1},
		{"no state", pinned, 1},
		{"disabled", strings.Replace(active, "512", "514", 1) + "," + pinned, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := filepath.Join(t.TempDir(), "request")
			t.Setenv("SEEN", seen)
			t.Setenv("REPLY", `{"type":"a{sv}","data":[{`+tc.attrs+`}]}`)
			if code := runPamAcct(); code != tc.want {
				t.Errorf("account result %d, want %d", code, tc.want)
			}
			if _, err := os.Stat(seen); err != nil {
				t.Error("account phase did not request the complete snapshot")
			}
		})
	}
}
