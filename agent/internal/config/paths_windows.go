package config

import (
	"os"
	"path/filepath"
)

func dataPath(name string) string {
	path := os.Getenv("ProgramData")
	if !filepath.IsAbs(path) {
		path = `C:\ProgramData`
	}
	return filepath.Join(path, "Kella", name)
}

func DefaultPath() string      { return dataPath("agent.yaml") }
func defaultTokenPath() string { return dataPath(filepath.Join("state", "token")) }
func defaultStatePath() string { return dataPath("state") }
