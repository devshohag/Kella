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

func TestFollowFromResumesAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mail.log")
	if err := os.WriteFile(path, []byte("before-1\nbefore-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func(start *Position, want ...string) Position {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		lines := make(chan Line, 8)
		go FollowFrom(ctx, path, lines, start)
		var last Position
		for _, w := range want {
			select {
			case got := <-lines:
				if got.Text != w {
					t.Fatalf("line = %q, want %q", got.Text, w)
				}
				last = got.Pos
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for %q", w)
			}
		}
		return last
	}
	appendLine := func(text string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(text + "\n")
		f.Close()
	}

	// First start has no saved position: existing lines are skipped.
	ctx, cancel := context.WithCancel(context.Background())
	lines := make(chan Line, 8)
	go FollowFrom(ctx, path, lines, nil)
	time.Sleep(700 * time.Millisecond)
	appendLine("live-1")
	got := <-lines
	cancel()
	if got.Text != "live-1" {
		t.Fatalf("first start read %q", got.Text)
	}

	// Lines written while stopped are read on the next start.
	appendLine("while-stopped-1")
	appendLine("while-stopped-2")
	pos := read(&got.Pos, "while-stopped-1", "while-stopped-2")

	// A file replaced while stopped is read from the beginning.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("rotated-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	read(&pos, "rotated-1")
}
