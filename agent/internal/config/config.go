// Package config loads /etc/kella/agent.yaml.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/mailfilter"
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
	Voice             VoiceConfig   `yaml:"voice"`
	Windows           WindowsConfig `yaml:"windows"`
	Databases         []Database    `yaml:"databases"`
	Docker            Docker        `yaml:"docker"`
	Kubernetes        Kubernetes    `yaml:"kubernetes"`
	Runtime           Runtime       `yaml:"runtime"`
	MailFilter        MailFilter    `yaml:"mailFilter"`
	MailDocker        MailDocker    `yaml:"mailDocker"`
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

type WindowsConfig struct {
	SecurityLog  bool   `yaml:"securityLog"`
	SystemLog    bool   `yaml:"systemLog"`
	Defender     bool   `yaml:"defender"`
	FirewallPort uint16 `yaml:"firewallPort"`
}

type MailFilter struct {
	Endpoint      string `yaml:"endpoint"`
	Adapter       string `yaml:"adapter"`
	TokenEnv      string `yaml:"tokenEnv"`
	AllowControls bool   `yaml:"allowControls"`
}

type WebSite struct {
	Site           string `yaml:"site"`
	Server         string `yaml:"server"`
	AccessLog      string `yaml:"accessLog"`
	ScanRoot       string `yaml:"scanRoot"`
	CPUUnit        string `yaml:"cpuUnit"`
	TrustedSignals bool   `yaml:"trustedSignals"`
}

type VoiceConfig struct {
	Provider        string            `yaml:"provider"`
	EventSocketPort uint16            `yaml:"eventSocketPort"`
	SecurityLog     string            `yaml:"securityLog"`
	CallLog         string            `yaml:"callLog"`
	Timezone        string            `yaml:"timezone"`
	Accounts        map[string]string `yaml:"accounts"`
	Trunks          []string          `yaml:"trunks"`
	RestrictTrunks  []string          `yaml:"restrictTrunks"`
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
	if c.MailFilter.Endpoint != "" && (!mailfilter.ValidEndpoint(c.MailFilter.Endpoint) ||
		!regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@+-]{0,127}$`).MatchString(c.MailFilter.Adapter) ||
		!regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`).MatchString(c.MailFilter.TokenEnv) || c.Kubernetes.Cluster != "") {
		return nil, fmt.Errorf("mailFilter requires an HTTPS or literal-loopback endpoint, adapter, tokenEnv and host agent")
	}
	if c.CloudURL == "" {
		return nil, fmt.Errorf("cloudUrl is required")
	}
	if c.HeartbeatInterval <= 0 || c.FlushInterval <= 0 {
		return nil, fmt.Errorf("heartbeatInterval and flushInterval must be positive")
	}
	if c.Actions.MaxBlockedIPs < 1 || c.Actions.MaxBlockedIPs > 5000 {
		return nil, fmt.Errorf("maxBlockedIps must be between 1 and 5000")
	}
	if err := validateDatabases(c.Databases); err != nil {
		return nil, err
	}
	if err := c.Docker.validate(); err != nil {
		return nil, err
	}
	if err := c.MailDocker.validate(c.Kubernetes.Cluster); err != nil {
		return nil, err
	}
	if err := c.Kubernetes.validate(); err != nil {
		return nil, err
	}
	if err := c.Runtime.validate(c.Docker.Socket != "" || c.Kubernetes.Cluster != ""); err != nil {
		return nil, err
	}
	if runtime.GOOS != "linux" && (len(c.Databases) > 0 || c.Docker.Socket != "" || c.Runtime.FalcoLog != "") {
		return nil, fmt.Errorf("database, Docker and Falco collection requires the Linux agent build")
	}
	if c.Kubernetes.Cluster != "" && (runtime.GOOS != "linux" || len(c.Databases) > 0 || c.Docker.Socket != "" || len(c.WebSites) > 0 ||
		len(c.FileIntegrity.Paths) > 0 || len(c.MonitoredServices) > 0) {
		return nil, fmt.Errorf("Kubernetes operator configuration requires a dedicated Linux instance")
	}
	if c.Kubernetes.Cluster != "" && c.EnrollmentKey == "" {
		c.EnrollmentKey = os.Getenv("KELLA_CLUSTER_ENROLLMENT_KEY")
	}
	if path := c.Actions.DovecotPasswdFile; path != "" &&
		(!filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) != "/etc/dovecot") {
		return nil, fmt.Errorf("dovecotPasswdFile must be an absolute file path under /etc/dovecot")
	}
	if len(c.MonitoredServices) > 32 {
		return nil, fmt.Errorf("monitoredServices accepts up to 32 service names")
	}
	for _, unit := range c.MonitoredServices {
		if runtime.GOOS == "windows" && !windowsService.MatchString(unit) || runtime.GOOS != "windows" && !serviceUnit.MatchString(unit) {
			return nil, fmt.Errorf("monitoredServices contains an invalid service name for %s", runtime.GOOS)
		}
	}
	if len(c.WebSites) > 16 {
		return nil, fmt.Errorf("webSites accepts up to 16 sites")
	}
	if len(c.Voice.Trunks) > 128 || len(c.Voice.Accounts) > 256 ||
		(c.Voice.SecurityLog != "" && c.Voice.SecurityLog == c.Voice.CallLog) {
		return nil, fmt.Errorf("voice requires separate log files and bounded trunk and account mappings")
	}
	if (c.Voice.Provider != "asterisk" && c.Voice.Provider != "freeswitch") ||
		(c.Voice.Provider == "asterisk" && c.Voice.EventSocketPort != 0) ||
		(c.Voice.Provider == "freeswitch" && (c.Voice.SecurityLog != "" || c.Voice.CallLog != "" || len(c.Voice.RestrictTrunks) > 0)) {
		return nil, fmt.Errorf("voice requires Asterisk file sources or a read-only FreeSWITCH event socket")
	}
	for _, path := range []string{c.Voice.SecurityLog, c.Voice.CallLog} {
		if path != "" && (!filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/") {
			return nil, fmt.Errorf("voice log paths must be absolute and clean")
		}
	}
	trunks := map[string]bool{}
	for _, trunk := range c.Voice.Trunks {
		if !VoiceTrunkPattern.MatchString(trunk) || trunks[trunk] {
			return nil, fmt.Errorf("voice requires unique lowercase trunk keys")
		}
		trunks[trunk] = true
	}
	for account, trunk := range c.Voice.Accounts {
		if !VoiceTrunkPattern.MatchString(account) || !trunks[trunk] {
			return nil, fmt.Errorf("voice account mappings require an explicitly configured trunk")
		}
	}
	for _, trunk := range c.Voice.RestrictTrunks {
		if !trunks[trunk] {
			return nil, fmt.Errorf("voice restrictions require an explicitly configured trunk")
		}
	}
	if c.Voice.Timezone != "" {
		if _, err := time.LoadLocation(c.Voice.Timezone); err != nil {
			return nil, fmt.Errorf("invalid voice timezone: %w", err)
		}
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
			if !filepath.IsAbs(path) || filepath.Clean(path) != path || !validIntegrityPath(path) || len(path) > 4096 {
				return nil, fmt.Errorf("fileIntegrity requires clean absolute paths below the filesystem root")
			}
		}
	}
	return c, nil
}

func validIntegrityPath(path string) bool {
	if runtime.GOOS != "windows" {
		return path != "/"
	}
	volume := filepath.VolumeName(path)
	return len(volume) == 2 && volume[1] == ':' && len(path) > 3 && !strings.Contains(path[2:], ":")
}

var windowsService = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
var serviceUnit = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,116}\.service$`)
var VoiceTrunkPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
var webHostname = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func Default() *Config {
	c := &Config{
		TokenPath:         defaultTokenPath(),
		StatePath:         defaultStatePath(),
		HeartbeatInterval: 60 * time.Second,
		FlushInterval:     5 * time.Second,
	}
	c.Windows.SecurityLog = true
	c.Windows.SystemLog = true
	c.Logs.Auth = "auto"
	c.Logs.Mail = "auto"
	c.Voice.Provider = "asterisk"
	c.Actions.DryRun = true
	c.Actions.RequireSigned = true
	c.Actions.MaxBlockedIPs = 5000
	return c
}
