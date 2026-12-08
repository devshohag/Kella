package config

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

var InfrastructureKey = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
var credentialVariable = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,95}$`)
var KubernetesLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var KubernetesName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,124}[a-z0-9])?$`)

type Kubernetes struct {
	Cluster         string   `yaml:"cluster"`
	Namespaces      []string `yaml:"namespaces"`
	Nodes           bool     `yaml:"nodes"`
	PauseRollouts   []string `yaml:"pauseRollouts"`
	ExcludeFindings []string `yaml:"excludeFindings"`
}

func (k Kubernetes) validate() error {
	if k.Cluster == "" && len(k.Namespaces) == 0 && len(k.PauseRollouts) == 0 && len(k.ExcludeFindings) == 0 && !k.Nodes {
		return nil
	}
	if !KubernetesLabel.MatchString(k.Cluster) || len(k.Namespaces) == 0 || len(k.Namespaces) > 8 || len(k.PauseRollouts) > 16 {
		return fmt.Errorf("Kubernetes requires a cluster name and one to eight named namespaces")
	}
	namespaces := map[string]bool{}
	for _, ns := range k.Namespaces {
		if !KubernetesLabel.MatchString(ns) || namespaces[ns] {
			return fmt.Errorf("Kubernetes namespaces must be distinct DNS labels")
		}
		namespaces[ns] = true
	}
	for _, target := range k.PauseRollouts {
		ns, name, found := strings.Cut(target, "/")
		if !found || !namespaces[ns] || !KubernetesName.MatchString(name) {
			return fmt.Errorf("Kubernetes rollout targets must be an allowed namespace and one Deployment name")
		}
	}
	if len(k.ExcludeFindings) > 32 {
		return fmt.Errorf("Kubernetes accepts up to 32 explicit finding exclusions")
	}
	for _, value := range k.ExcludeFindings {
		parts := strings.Split(value, "/")
		if len(parts) != 3 || !namespaces[parts[0]] || !KubernetesName.MatchString(parts[2]) ||
			(parts[1] != "pod" && parts[1] != "deployment" && parts[1] != "service") {
			return fmt.Errorf("Kubernetes exclusions require exact namespace/kind/name targets")
		}
	}
	return nil
}

type Docker struct {
	Socket          string   `yaml:"socket"`
	Scanner         Scanner  `yaml:"scanner"`
	ExcludeFindings []string `yaml:"excludeFindings"`
	PauseContainers []string `yaml:"pauseContainers"`
}

type Runtime struct {
	FalcoLog  string `yaml:"falcoLog"`
	WriterUID uint32 `yaml:"writerUid"`
}

func (r Runtime) validate(sourceEnabled bool) error {
	if r.FalcoLog == "" {
		return nil
	}
	if !sourceEnabled || !filepath.IsAbs(r.FalcoLog) || filepath.Clean(r.FalcoLog) != r.FalcoLog || filepath.Dir(r.FalcoLog) == "/" {
		return fmt.Errorf("Falco requires an absolute dedicated log path and a Docker or Kubernetes source")
	}
	return nil
}

type Scanner struct {
	Executable string   `yaml:"executable"`
	CacheDir   string   `yaml:"cacheDir"`
	Images     []string `yaml:"images"`
}

func (s Scanner) validate() error {
	if s.Executable == "" && s.CacheDir == "" && len(s.Images) == 0 {
		return nil
	}
	if !filepath.IsAbs(s.Executable) || filepath.Clean(s.Executable) != s.Executable ||
		!filepath.IsAbs(s.CacheDir) || filepath.Clean(s.CacheDir) != s.CacheDir || len(s.Images) == 0 || len(s.Images) > 4 {
		return fmt.Errorf("Trivy requires absolute executable and cache paths and one to four explicit digests")
	}
	seen := map[string]bool{}
	for _, image := range s.Images {
		if !RegistryDigest.MatchString(image) || seen[image] {
			return fmt.Errorf("Trivy image scope requires distinct registry digests")
		}
		seen[image] = true
	}
	return nil
}

var RegistryDigest = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,179}@sha256:[a-f0-9]{64}$`)

func (d Docker) validate() error {
	if d.Socket != "" && (!filepath.IsAbs(d.Socket) || filepath.Clean(d.Socket) != d.Socket || d.Socket == "/") {
		return fmt.Errorf("docker socket requires a clean absolute Unix socket path")
	}
	if d.Socket == "" && d.Scanner.Executable != "" {
		return fmt.Errorf("Docker scanner requires a configured inventory socket")
	}
	if len(d.ExcludeFindings) > 32 || len(d.PauseContainers) > 16 || d.Socket == "" && len(d.ExcludeFindings)+len(d.PauseContainers) > 0 {
		return fmt.Errorf("Docker requires a socket and bounded explicit container scope")
	}
	for _, list := range [][]string{d.ExcludeFindings, d.PauseContainers} {
		for _, name := range list {
			if !InfrastructureKey.MatchString(name) {
				return fmt.Errorf("Docker container scope requires exact names")
			}
		}
	}
	return d.Scanner.validate()
}

type Database struct {
	Name                string `yaml:"name"`
	Engine              string `yaml:"engine"`
	DSNEnv              string `yaml:"dsnEnv"`
	AuthLog             string `yaml:"authLog"`
	AuthDockerSocket    string `yaml:"authDockerSocket"`
	AuthDockerContainer string `yaml:"authDockerContainer"`
}

func validateDatabases(databases []Database) error {
	if len(databases) > 16 {
		return fmt.Errorf("databases accepts up to 16 sources")
	}
	names := map[string]bool{}
	logs := map[string]bool{}
	containers := map[string]bool{}
	for _, database := range databases {
		if !InfrastructureKey.MatchString(database.Name) || names[database.Name] ||
			(database.Engine != "postgresql" && database.Engine != "mysql") || !credentialVariable.MatchString(database.DSNEnv) {
			return fmt.Errorf("database requires a unique name, supported engine and DSN environment variable")
		}
		names[database.Name] = true
		if database.AuthDockerSocket != "" || database.AuthDockerContainer != "" {
			key := database.AuthDockerSocket + ":" + database.AuthDockerContainer
			if database.Engine != "postgresql" || database.AuthLog != "" || len("source.database_docker."+database.Name) > 64 ||
				!filepath.IsAbs(database.AuthDockerSocket) || filepath.Clean(database.AuthDockerSocket) != database.AuthDockerSocket ||
				database.AuthDockerSocket == "/" || !MailContainerName.MatchString(database.AuthDockerContainer) || containers[key] {
				return fmt.Errorf("PostgreSQL Docker authentication requires an absolute socket, distinct exact container and no authLog")
			}
			containers[key] = true
		}
		if database.AuthLog != "" {
			if database.Engine != "postgresql" || !filepath.IsAbs(database.AuthLog) || filepath.Clean(database.AuthLog) != database.AuthLog || logs[database.AuthLog] {
				return fmt.Errorf("database authLog requires a dedicated absolute PostgreSQL log path")
			}
			logs[database.AuthLog] = true
		}
	}
	return nil
}
