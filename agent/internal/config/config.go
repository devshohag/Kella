// Package config loads /etc/kella/agent.yaml.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	// CloudURL is the Kella API base URL, e.g. https://api.kella.example.
	CloudURL string `yaml:"cloudUrl"`
	// EnrollmentKey is used once on first start; the agent then stores a token in TokenPath.
	EnrollmentKey string `yaml:"enrollmentKey"`
	TokenPath     string `yaml:"tokenPath"`
	StatePath     string `yaml:"statePath"`

	HeartbeatInterval time.Duration `yaml:"heartbeatInterval"`
	FlushInterval     time.Duration `yaml:"flushInterval"`
	MonitoredServices []string      `yaml:"monitoredServices"`
	WebSites          []WebSite     `yaml:"webSites"`
	FileIntegrity     struct {
		Paths   []string `yaml:"paths"`
		Exclude []string `yaml:"exclude"`
	} `yaml:"fileIntegrity"`

	Logs struct {
		Auth string `yaml:"auth"`
		Mail string `yaml:"mail"`
	} `yaml:"logs"`

	Actions struct {
		// DryRun logs commands instead of executing them. Default true until you trust the setup.
		DryRun bool `yaml:"dryRun"`
		// RequireSigned rejects commands without a valid Ed25519 signature (SPEC §8.5). Must be true in production.
		RequireSigned bool `yaml:"requireSigned"`
		// CommandPublicKey is the base64 Ed25519 public key of the cloud.
		CommandPublicKey  string   `yaml:"commandPublicKey"`
		Allowlist         []string `yaml:"allowlist"`
		MaxBlockedIPs     int      `yaml:"maxBlockedIps"`
		DovecotPasswdFile string   `yaml:"dovecotPasswdFile"`
	} `yaml:"actions"`
}

type WebSite struct {
	Site           string `yaml:"site"`
	Server         string `yaml:"server"`
	AccessLog      string `yaml:"accessLog"`
	ScanRoot       string `yaml:"scanRoot"`
	CPUUnit        string `yaml:"cpuUnit"`
	TrustedSignals bool   `yaml:"trustedSignals"`
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	c := Default()
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if c.CloudURL == "" {
		return nil, fmt.Errorf("cloudUrl is required")
	}
	if c.HeartbeatInterval <= 0 {
		return nil, fmt.Errorf("heartbeatInterval must be positive")
	}
	if c.Actions.MaxBlockedIPs < 1 || c.Actions.MaxBlockedIPs > 5000 {
		return nil, fmt.Errorf("maxBlockedIps must be between 1 and 5000")
	}
	if path := c.Actions.DovecotPasswdFile; path != "" &&
		(!filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) != "/etc/dovecot") {
		return nil, fmt.Errorf("dovecotPasswdFile must be an absolute file path under /etc/dovecot")
	}
	if len(c.MonitoredServices) > 32 {
		return nil, fmt.Errorf("monitoredServices accepts up to 32 systemd units")
	}
	for _, unit := range c.MonitoredServices {
		if !serviceUnit.MatchString(unit) {
			return nil, fmt.Errorf("monitoredServices requires a systemd .service unit name")
		}
	}
	if len(c.WebSites) > 16 {
		return nil, fmt.Errorf("webSites accepts up to 16 sites")
	}
	sites, logs := map[string]bool{}, map[string]bool{}
	units := map[string]bool{}
	var scanRoots []string
	for _, site := range c.WebSites {
		if len(site.Site) > 253 || !webHostname.MatchString(site.Site) || sites[site.Site] ||
			(site.Server != "nginx" && site.Server != "apache") || !filepath.IsAbs(site.AccessLog) ||
			filepath.Clean(site.AccessLog) != site.AccessLog || logs[site.AccessLog] {
			return nil, fmt.Errorf("webSites requires unique lowercase hostnames and dedicated absolute nginx or apache access logs")
		}
		sites[site.Site], logs[site.AccessLog] = true, true
		if site.ScanRoot != "" && (filepath.Clean(site.ScanRoot) != site.ScanRoot ||
			!strings.HasPrefix(filepath.ToSlash(site.ScanRoot), "/var/www/")) {
			return nil, fmt.Errorf("webSites scanRoot requires a dedicated path below /var/www")
		}
		if site.ScanRoot != "" {
			for _, root := range scanRoots {
				if root == site.ScanRoot || strings.HasPrefix(root, site.ScanRoot+"/") || strings.HasPrefix(site.ScanRoot, root+"/") {
					return nil, fmt.Errorf("webSites scan roots must not overlap")
				}
			}
			scanRoots = append(scanRoots, site.ScanRoot)
		}
		if site.CPUUnit != "" {
			if site.CPUUnit != "kella-site-"+site.Site+".service" || units[site.CPUUnit] {
				return nil, fmt.Errorf("webSites cpuUnit requires a dedicated kella-site-<site>.service unit")
			}
			units[site.CPUUnit] = true
		}
	}
	for _, paths := range [][]string{c.FileIntegrity.Paths, c.FileIntegrity.Exclude} {
		if len(paths) > 32 {
			return nil, fmt.Errorf("fileIntegrity accepts up to 32 paths or exclusions")
		}
		for _, path := range paths {
			if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || len(path) > 4096 {
				return nil, fmt.Errorf("fileIntegrity requires clean absolute paths below the filesystem root")
			}
		}
	}
	return c, nil
}

var serviceUnit = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,116}\.service$`)
var webHostname = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func Default() *Config {
	c := &Config{
		TokenPath:         "/etc/kella/token",
		StatePath:         "/var/lib/kella",
		HeartbeatInterval: 60 * time.Second,
		FlushInterval:     5 * time.Second,
	}
	c.Logs.Auth = "auto"
	c.Logs.Mail = "auto"
	c.Actions.DryRun = true
	c.Actions.RequireSigned = true
	c.Actions.MaxBlockedIPs = 5000
	return c
}
