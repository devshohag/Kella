package tail

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFollowRotationAndTruncation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	ctx, cancel := context.WithCancel(context.Background())
	lines := make(chan string, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		Follow(ctx, path, lines)
	}()
	defer func() { cancel(); <-done }()
	wait := func(want string) {
		t.Helper()
		select {
		case got := <-lines:
			if got != want {
				t.Fatalf("line = %q, want %q", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %q", want)
		}
	}
	write := func(name, contents string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Wait for the initial open attempt before creating the log.
	time.Sleep(550 * time.Millisecond)
	write(path, strings.Repeat("x", 70*1024)+"\nfirst\n")
	wait("first")
	write(path, "truncated\n")
	wait("truncated")
	rotated := path + ".1"
	if err := os.Rename(path, rotated); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(rotated, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.WriteString("last in rotated log\n")
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	wait("last in rotated log")
	write(path, "first in replacement\n")
	wait("first in replacement")
}
