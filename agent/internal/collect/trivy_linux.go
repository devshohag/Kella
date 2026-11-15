package collect

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/devshohag/kella/agent/internal/config"
)

type Vulnerability struct {
	VulnerabilityID, PkgName, InstalledVersion, FixedVersion, Severity string
}

var trivyAdvisory = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$`)
var packageField = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@.+/_: =,~-]{0,149}$`)

// TrivyDBStatus treats the scheduled database refresh as a separate service responsibility.
func TrivyDBStatus(cache string, now time.Time) string {
	f, err := os.Open(filepath.Join(cache, "db", "metadata.json"))
	if err != nil {
		return "unavailable"
	}
	defer f.Close()
	var metadata struct{ UpdatedAt, NextUpdate time.Time }
	if json.NewDecoder(io.LimitReader(f, 4096)).Decode(&metadata) != nil || metadata.UpdatedAt.IsZero() || metadata.NextUpdate.IsZero() || metadata.UpdatedAt.After(now.Add(time.Minute)) {
		return "unavailable"
	}
	if now.After(metadata.NextUpdate.Add(24*time.Hour)) || now.Sub(metadata.UpdatedAt) > 72*time.Hour {
		return "stale"
	}
	return "available"
}

func ScanTrivy(ctx context.Context, scanner config.Scanner, digest string) ([]Vulnerability, error) {
	if !config.RegistryDigest.MatchString(digest) {
		return nil, errors.New("invalid scanner image digest")
	}
	ctx, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, scanner.Executable, "image", "--cache-dir", scanner.CacheDir,
		"--image-src", "remote", "--scanners", "vuln", "--skip-db-update", "--skip-java-db-update",
		"--timeout", "90s", "--format", "json", "--quiet", digest)
	cmd.WaitDelay = time.Second
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "GOMEMLIMIT=384MiB"}
	for _, name := range []string{"TRIVY_USERNAME", "TRIVY_PASSWORD", "TRIVY_TOKEN", "SSL_CERT_FILE"} {
		if value, exists := os.LookupEnv(name); exists {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	output := scanOutput{limit: 2 << 20}
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return nil, errors.New("configured Trivy scan failed or exceeded budget")
	}
	return parseTrivy(output.Bytes())
}

func parseTrivy(raw []byte) ([]Vulnerability, error) {
	var report struct {
		SchemaVersion int
		Results       []struct{ Vulnerabilities []Vulnerability }
	}
	if json.Unmarshal(raw, &report) != nil || report.SchemaVersion != 2 {
		return nil, errors.New("unsupported Trivy JSON report")
	}
	seen := make(map[string]bool)
	var findings []Vulnerability
	for _, result := range report.Results {
		for _, item := range result.Vulnerabilities {
			if !trivyAdvisory.MatchString(item.VulnerabilityID) || !packageField.MatchString(item.PkgName) ||
				!packageField.MatchString(item.InstalledVersion) {
				continue
			}
			if !packageField.MatchString(item.FixedVersion) {
				item.FixedVersion = ""
			}
			item.Severity = strings.ToLower(item.Severity)
			switch item.Severity {
			case "critical", "high", "medium", "low":
			default:
				item.Severity = "unknown"
			}
			key := strings.Join([]string{item.VulnerabilityID, item.PkgName, item.InstalledVersion, item.FixedVersion}, "\x00")
			if seen[key] {
				continue
			}
			seen[key] = true
			findings = append(findings, item)
		}
	}
	if len(findings) > 128 {
		rank := map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}
		sort.SliceStable(findings, func(i, j int) bool { return rank[findings[i].Severity] > rank[findings[j].Severity] })
		return findings[:128], errors.New("scan findings truncated")
	}
	return findings, nil
}
