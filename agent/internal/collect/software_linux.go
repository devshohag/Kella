package collect

import (
	"context"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// SoftwarePackage is one key package version reported for CVE matching.
// Name is the canonical product key the cloud matcher understands.
type SoftwarePackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// canonical package names per distro package manager. Several distro
// package names can map to one product (e.g. httpd/apache2); the first
// installed one wins.
var softwarePackages = map[string][]string{
	"openssh":    {"openssh-server", "openssh"},
	"nginx":      {"nginx"},
	"apache":     {"apache2", "httpd"},
	"php":        {"php", "php-cli", "php-common"},
	"mysql":      {"mysql-server", "mysql-community-server", "mariadb-server", "mariadb"},
	"postgresql": {"postgresql", "postgresql-server"},
	"docker":     {"docker-ce", "docker.io", "docker", "moby-engine"},
	"openssl":    {"openssl", "openssl-libs", "libssl3", "libssl1.1"},
}

// SoftwareVersions reads installed versions of key packages from the local
// package database (dpkg-query or rpm) plus the running kernel. Read-only,
// no network. Missing packages are simply absent from the result.
func SoftwareVersions(ctx context.Context) []SoftwarePackage {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	installed := map[string]string{}
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		if out := runProbe(ctx, "dpkg-query", "-W", "-f=${Package} ${Version}\n"); out != "" {
			installed = parseDpkgVersions(out)
		}
	}
	if len(installed) == 0 {
		if _, err := exec.LookPath("rpm"); err == nil {
			if out := runProbe(ctx, "rpm", "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n"); out != "" {
				installed = parseRpmVersions(out)
			}
		}
	}
	var result []SoftwarePackage
	for canonical, names := range softwarePackages {
		for _, name := range names {
			if version, ok := installed[name]; ok && version != "" {
				result = append(result, SoftwarePackage{Name: canonical, Version: version})
				break
			}
		}
	}
	if kernel := kernelRelease(); kernel != "" {
		result = append(result, SoftwarePackage{Name: "kernel", Version: kernel})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}

func runProbe(ctx context.Context, name string, args ...string) string {
	command := exec.CommandContext(ctx, name, args...)
	command.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	command.WaitDelay = 250 * time.Millisecond
	var output cappedOutput
	command.Stdout = &output
	if err := command.Run(); err != nil {
		return ""
	}
	return string(output)
}

type cappedOutput []byte

func (o *cappedOutput) Write(data []byte) (int, error) {
	const limit = 1 << 20
	if len(*o) >= limit {
		return len(data), nil
	}
	if len(data) > limit-len(*o) {
		data = data[:limit-len(*o)]
	}
	*o = append(*o, data...)
	return len(data), nil
}

func parseDpkgVersions(output string) map[string]string {
	return parseNameVersionLines(output)
}

func parseRpmVersions(output string) map[string]string {
	return parseNameVersionLines(output)
}

func parseNameVersionLines(output string) map[string]string {
	installed := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		name, version, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok || name == "" {
			continue
		}
		version = strings.TrimSpace(version)
		// dpkg arch suffixes (nginx:amd64) and epochs (1:2.3) are not
		// part of the upstream version the matcher compares.
		name = strings.Split(name, ":")[0]
		if _, epoch, found := strings.Cut(version, ":"); found {
			version = epoch
		}
		if version != "" {
			if _, exists := installed[name]; !exists {
				installed[name] = version
			}
		}
	}
	return installed
}

func kernelRelease() string {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
