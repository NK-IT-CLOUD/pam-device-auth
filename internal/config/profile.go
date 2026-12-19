package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DirectoryProfilePath names the non-secret record written by setup or upgrade.
func DirectoryProfilePath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "directory-profile")
}

// LoadLDAPProfile checks just the login policy against the last setup.
// A host with a separately managed directory can declare an explicit profile
// without a setup record. Only a known LLDAP host can omit the whole block.
func LoadLDAPProfile(path string) (string, error) {
	if path == "" {
		path = DefaultConfigPath
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read config: %w", err)
	}
	var keys struct {
		LDAP *struct {
			Profile string `json:"profile"`
		} `json:"ldap"`
	}
	if err := json.Unmarshal(data, &keys); err != nil {
		return "", fmt.Errorf("parse config: %w", err)
	}
	var installed string
	data, err = os.ReadFile(DirectoryProfilePath(path))
	switch {
	case err == nil:
		installed = strings.TrimSuffix(string(data), "\n")
		if installed != LDAPProfileLLDAP && installed != LDAPProfileAD {
			return "", fmt.Errorf("invalid directory-profile record, re-run --setup-ldap")
		}
	case !os.IsNotExist(err):
		return "", fmt.Errorf("read directory-profile: %w", err)
	}
	if keys.LDAP == nil {
		if installed == LDAPProfileLLDAP {
			return installed, nil
		}
		return "", fmt.Errorf("ldap.profile is required without a recorded LLDAP setup")
	}
	switch p := keys.LDAP.Profile; p {
	case LDAPProfileLLDAP, LDAPProfileAD:
		if installed != "" && p != installed {
			return "", fmt.Errorf("ldap.profile %q does not match the installed profile %q, check the config and re-run --setup-ldap", p, installed)
		}
		return p, nil
	case "":
		return "", fmt.Errorf("ldap.profile is not set (%q or %q)", LDAPProfileLLDAP, LDAPProfileAD)
	default:
		return "", fmt.Errorf("ldap.profile %q is not %q or %q", p, LDAPProfileLLDAP, LDAPProfileAD)
	}
}
