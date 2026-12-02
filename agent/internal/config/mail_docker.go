package config

import (
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
)

type MailDocker struct {
	Socket  string             `yaml:"socket"`
	Sources []MailDockerSource `yaml:"sources"`
}

type MailDockerSource struct {
	Name    string `yaml:"name"`
	Service string `yaml:"service"`
}

var MailContainerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

func (m MailDocker) validate(cluster string) error {
	if len(m.Sources) == 0 && m.Socket == "" {
		return nil
	}
	if runtime.GOOS != "linux" || cluster != "" || len(m.Sources) == 0 || len(m.Sources) > 8 ||
		!filepath.IsAbs(m.Socket) || filepath.Clean(m.Socket) != m.Socket || m.Socket == "/" {
		return fmt.Errorf("mailDocker requires a Linux host, absolute Unix socket and one to eight sources")
	}
	seen := map[string]bool{}
	for _, source := range m.Sources {
		if !MailContainerName.MatchString(source.Name) || seen[source.Name] ||
			(source.Service != "dovecot" && source.Service != "postfix") {
			return fmt.Errorf("mailDocker sources require distinct exact container names and postfix or dovecot service")
		}
		seen[source.Name] = true
	}
	return nil
}
