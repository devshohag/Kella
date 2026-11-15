package detect

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"
)

type serviceProbe struct {
	binary string
	args   []string
	config string
}

var serviceProbes = map[string]serviceProbe{
	"postfix":    {"postconf", []string{"-h", "mail_version"}, "/etc/postfix/main.cf"},
	"dovecot":    {"dovecot", []string{"--version"}, "/etc/dovecot/dovecot.conf"},
	"nginx":      {"nginx", []string{"-v"}, "/etc/nginx/nginx.conf"},
	"asterisk":   {"asterisk", []string{"-V"}, "/etc/asterisk/asterisk.conf"},
	"freeswitch": {"freeswitch", []string{"-version"}, "/etc/freeswitch/freeswitch.xml"},
}

var versionPattern = regexp.MustCompile(`(?m)^(?:nginx version: nginx/|Asterisk |FreeSWITCH version: )?([0-9]+\.[0-9]+(?:\.[0-9]+)?[A-Za-z0-9._+~-]*)(?:[ \t]|\r?$)`)

func addServiceCapabilities(ctx context.Context, facts map[string]string, detected []string, probe func(context.Context, serviceProbe) (string, string)) {
	for _, service := range detected {
		prefix := "service." + service
		spec, ok := serviceProbes[service]
		if !ok {
			facts[prefix+".version_probe"] = "unsupported"
			facts[prefix+".config_file"] = "unsupported"
			continue
		}
		facts[prefix+".config_file"] = readable(spec.config)
		version, status := probe(ctx, spec)
		facts[prefix+".version_probe"] = status
		if version != "" {
			facts["version."+service] = version
		}
	}
}

func probeVersion(ctx context.Context, spec serviceProbe) (string, string) {
	output, status := runProbe(ctx, spec.binary, spec.args...)
	if status != "available" {
		return "", status
	}
	return parseProbeVersion(output)
}

func parseProbeVersion(output string) (string, string) {
	if match := versionPattern.FindStringSubmatch(output); len(match) == 2 && len(match[1]) <= 64 {
		return match[1], "available"
	}
	return "", "degraded"
}

func runProbe(ctx context.Context, binary string, args ...string) (string, string) {
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"} {
		path := filepath.Join(dir, binary)
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", fileStatus(err)
		}
		if !info.Mode().IsRegular() {
			return "", "unsupported"
		}
		timeout, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		command := exec.CommandContext(timeout, path, args...)
		command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		command.WaitDelay = 250 * time.Millisecond
		var output probeOutput
		command.Stdout, command.Stderr = &output, &output
		if err := command.Run(); err != nil {
			if errors.Is(err, os.ErrPermission) {
				return "", "permission-denied"
			}
			return string(output), "degraded"
		}
		return string(output), "available"
	}
	return "", "needs-configuration"
}

type probeOutput []byte

func (output *probeOutput) Write(data []byte) (int, error) {
	const limit = 4096
	n := min(len(data), limit-len(*output))
	*output = append(*output, data[:n]...)
	return len(data), nil
}
