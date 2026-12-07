//go:build linux && kella_docker_mail_native

package collect

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/config"
)

// Run against an explicitly provisioned disposable Docker container that prints
// "fixture-only". This test reads only inspect/log endpoints; it never creates
// or changes containers and must not be pointed at production mail services.
func TestDockerMailNativeEngine(t *testing.T) {
	name := os.Getenv("KELLA_DOCKER_MAIL_FIXTURE")
	if !strings.HasPrefix(name, "kella-mail-timestamp-") || !config.MailContainerName.MatchString(name) {
		t.Fatal("set KELLA_DOCKER_MAIL_FIXTURE to an owned kella-mail-timestamp-* fixture")
	}
	source := OpenDocker("/var/run/docker.sock")
	defer source.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	page, err := source.MailLogs(ctx, name, time.Now().UTC().Add(-30*time.Minute), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range page.Lines {
		if line.Text == "fixture-only" {
			return
		}
	}
	t.Fatal("the native Engine request did not return the owned fixture record")
}
