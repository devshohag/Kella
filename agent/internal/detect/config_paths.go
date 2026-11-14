package detect

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// activeConfigStatus checks active configuration files in the agent's filesystem.
// Process arguments are hints and are never passed to a service executable.
func activeConfigStatus(procRoot string, facts map[string]string, detected []string, postfixDefault func(string) string) string {
	services := make(map[string]string)
	for _, name := range detected {
		if name == "nginx" || name == "dovecot" || name == "postfix" {
			services[name] = "unsupported"
		}
	}
	if len(services) == 0 {
		return ""
	}
	processes, err := os.ReadDir(procRoot)
	if err != nil {
		for name := range services {
			facts["service."+name+".active_config_file"] = fileStatus(err)
		}
		return ""
	}
	paths := make(map[string]string)
	postfixDirectoryUnknown := false
	for _, process := range processes {
		if !process.IsDir() || !isDigits(process.Name()) {
			continue
		}
		dir := filepath.Join(procRoot, process.Name())
		name, err := os.ReadFile(filepath.Join(dir, "comm"))
		service := strings.TrimSpace(string(name))
		if service == "master" || service == "postfix" {
			if !isPostfixMaster(dir) {
				continue
			}
			service = "postfix"
		}
		if _, tracked := services[service]; err != nil || !tracked {
			continue
		}
		if services[service] == "degraded" {
			continue
		}
		var path string
		if service == "postfix" {
			path, err = postfixConfigDir(dir)
		} else {
			var args []string
			args, err = readProcessArgs(filepath.Join(dir, "cmdline"))
			// Preserve support for service titles padded with NUL bytes.
			for len(args) > 0 && args[len(args)-1] == "" {
				args = args[:len(args)-1]
			}
			path = explicitConfigPath(service, args)
		}
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue // The process exited while being inspected.
			}
			services[service] = fileStatus(err)
			continue
		}
		if path == "" && service != "postfix" {
			continue
		}
		// Do not interpret paths from a different mount namespace or root.
		for _, name := range []string{"ns/mnt", "root"} {
			if status := sameFileStatus(filepath.Join(dir, name), filepath.Join(procRoot, "self", name)); status != "available" {
				services[service] = status
				break
			}
		}
		if services[service] != "unsupported" {
			continue
		}
		if path == "" {
			path = postfixDefault(dir)
			if path == "" {
				postfixDirectoryUnknown = true
				continue
			}
		}
		if previous, found := paths[service]; found && previous != path {
			services[service] = "degraded"
			continue
		}
		paths[service] = path
	}
	var postfixDirectory string
	for service, status := range services {
		if path, found := paths[service]; found && status == "unsupported" {
			if service == "postfix" {
				status = "degraded"
				if !postfixDirectoryUnknown {
					status = readableConfig(strings.TrimRight(path, "/") + "/main.cf")
					if status == "enabled" {
						status = readableConfig(strings.TrimRight(path, "/") + "/master.cf")
					}
					if status == "enabled" {
						postfixBindAddresses(strings.TrimRight(path, "/")+"/main.cf", facts)
						postfixDirectory = path
					}
				}
			} else {
				status = readableConfig(path)
			}
		}
		facts["service."+service+".active_config_file"] = status
	}
	return postfixDirectory
}

// StandardPostfixActive verifies the fixed local configuration used by the queue collector.
func StandardPostfixActive(ctx context.Context) bool {
	return strings.TrimRight(activeConfigStatus("/proc", map[string]string{}, []string{"postfix"},
		postfixDefaultConfig(ctx, runProbe)), "/") == "/etc/postfix"
}

func sameFileStatus(first, second string) string {
	a, err := os.Stat(first)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return "permission-denied"
		}
		return "degraded"
	}
	b, err := os.Stat(second)
	if err != nil || !os.SameFile(a, b) {
		return "degraded"
	}
	return "available"
}

func readProcessArgs(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	const limit = 16 * 1024
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > limit || data[len(data)-1] != 0 {
		return nil, errors.New("unavailable process arguments")
	}
	return strings.Split(string(data[:len(data)-1]), "\x00"), nil
}

func explicitConfigPath(service string, args []string) string {
	if service == "nginx" && len(args) == 1 {
		if title, ok := strings.CutPrefix(args[0], "nginx: master process "); ok {
			args = nginxTitleArgs(title)
		}
	}
	if len(args) == 0 || filepath.Base(args[0]) != service {
		return ""
	}
	var config, prefix string
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if service != "nginx" && arg != "-c" {
			continue
		}
		if len(arg) < 2 || arg[0] != '-' || !strings.ContainsRune("cpgel", rune(arg[1])) {
			continue
		}
		value := arg[2:]
		if value == "" {
			i++
			if i == len(args) {
				return ""
			}
			value = args[i]
		}
		switch arg[1] {
		case 'c':
			config = value
		case 'p':
			prefix = value
		}
	}
	if filepath.IsAbs(config) {
		return config
	}
	if service == "nginx" && config != "" && filepath.IsAbs(prefix) {
		// Preserve kernel path resolution across symlinks and parent components.
		return strings.TrimRight(prefix, "/") + "/" + config
	}
	return ""
}

// nginx joins its original arguments with spaces when setting the master title.
// Only accept the simple form with explicit config and optional prefix flags.
func nginxTitleArgs(title string) []string {
	if strings.ContainsAny(title, "\t\r\n'\"\\") {
		return nil
	}
	args := strings.Split(title, " ")
	config, prefix := false, false
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if len(arg) < 2 || arg[0] != '-' {
			return nil
		}
		switch arg[1] {
		case 'c':
			if config {
				return nil
			}
			config = true
		case 'p':
			if prefix {
				return nil
			}
			prefix = true
		default:
			return nil
		}
		if len(arg) == 2 {
			i++
			if i == len(args) || args[i] == "" || strings.HasPrefix(args[i], "-") {
				return nil
			}
		}
	}
	if !config {
		return nil
	}
	return args
}
