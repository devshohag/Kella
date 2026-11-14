package detect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Query compiled defaults only when an inspected master has no override.
func postfixDefaultConfig(ctx context.Context, probe func(context.Context, string, ...string) (string, string)) func(string) string {
	defaults := sync.OnceValues(func() (string, string) {
		output, status := probe(ctx, "postconf", "-d", "-h", "config_directory", "daemon_directory")
		config, daemon, ok := strings.Cut(strings.TrimSuffix(output, "\n"), "\n")
		if status != "available" || !ok || !strings.HasSuffix(output, "\n") || strings.ContainsAny(output, "\r\x00") ||
			strings.Contains(daemon, "\n") || !filepath.IsAbs(config) || !filepath.IsAbs(daemon) {
			return "", ""
		}
		return config, strings.TrimRight(daemon, "/") + "/master"
	})
	return func(processDir string) string {
		config, master := defaults()
		if config != "" && sameFileStatus(filepath.Join(processDir, "exe"), master) == "available" {
			return config
		}
		return ""
	}
}

func isPostfixMaster(processDir string) bool {
	exe, err := os.Readlink(filepath.Join(processDir, "exe"))
	if err != nil || filepath.Base(exe) != "master" {
		return false
	}
	for _, component := range strings.Split(exe, "/") {
		if component == "postfix" {
			return true
		}
	}
	return false
}

func postfixConfigDir(processDir string) (string, error) {
	args, err := readProcessArgs(filepath.Join(processDir, "cmdline"))
	if err != nil {
		return "", err
	}
	directory, err := postfixConfigArg(args)
	if err != nil || directory != "" {
		return directory, err
	}
	return postfixConfigEnv(processDir)
}

// master applies its -c options in order before reading the configuration.
func postfixConfigArg(args []string) (string, error) {
	if len(args) == 0 || filepath.Base(args[0]) != "master" {
		return "", errors.New("unrecognized Postfix master arguments")
	}
	var directory string
	hasConfig := false
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if arg == "--" && i == len(args)-1 {
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			return "", errors.New("unrecognized Postfix master argument")
		}
		for offset := 1; offset < len(arg); offset++ {
			option := arg[offset]
			if strings.ContainsRune("Ddistvw", rune(option)) {
				continue
			}
			if option != 'c' && option != 'e' {
				return "", errors.New("unrecognized Postfix master option")
			}
			value := arg[offset+1:]
			if value == "" {
				i++
				if i == len(args) {
					return "", errors.New("missing Postfix master option value")
				}
				value = args[i]
			}
			if option == 'c' {
				directory, hasConfig = value, true
			}
			break
		}
	}
	if hasConfig && !filepath.IsAbs(directory) {
		return "", errors.New("Postfix config directory is not absolute")
	}
	return directory, nil
}

func postfixConfigEnv(processDir string) (string, error) {
	file, err := os.Open(filepath.Join(processDir, "environ"))
	if err != nil {
		return "", err
	}
	defer file.Close()
	const limit = 64 * 1024
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return "", err
	}
	if len(data) > limit || (len(data) > 0 && data[len(data)-1] != 0) {
		return "", errors.New("incomplete Postfix process environment")
	}
	var directory string
	found := false
	for len(data) > 0 {
		entry, rest, _ := bytes.Cut(data, []byte{0})
		if raw, ok := bytes.CutPrefix(entry, []byte("MAIL_CONFIG=")); ok {
			value := string(raw)
			if found || !filepath.IsAbs(value) {
				return "", errors.New("ambiguous Postfix config directory")
			}
			directory, found = value, true
		}
		data = rest
	}
	return directory, nil
}
