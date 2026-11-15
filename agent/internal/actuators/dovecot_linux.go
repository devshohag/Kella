package actuators

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// DovecotPasswdFileReset rotates one exact account to an undisclosed password for containment.
func DovecotPasswdFileReset(path string) func(context.Context, string) error {
	reset := dovecotPasswdFileReset(path, runDoveadm)
	return func(ctx context.Context, mailbox string) error {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(probeCtx, "/usr/bin/doveconf", "-n")
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		output, err := readMailCommandOutput(cmd, 256*1024)
		if err != nil || !configuredDovecotPassdb(output, path) {
			return errors.New("Dovecot password backend is unsupported or could not be verified")
		}
		return reset(ctx, mailbox)
	}
}

func readMailCommandOutput(cmd *exec.Cmd, limit int64) (string, error) {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	var output bytes.Buffer
	count, readErr := io.Copy(&output, io.LimitReader(stdout, limit+1))
	if readErr != nil || count > limit {
		_ = cmd.Process.Kill()
		_ = stdout.Close()
	}
	if err := errors.Join(readErr, cmd.Wait()); err != nil {
		return "", err
	}
	if count > limit {
		return "", errors.New("mail command output exceeded the size limit")
	}
	return output.String(), nil
}

// The supported configuration has one literal passwd-file passdb and no username rewrite.
func configuredDovecotPassdb(output, path string) bool {
	found := false
	lines := strings.Split(output, "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "auth_username_format =") || strings.HasPrefix(line, "auth_default_realm =") {
			return false
		}
		if line != "passdb {" {
			continue
		}
		if found || i+3 >= len(lines) {
			return false
		}
		args := strings.Fields(strings.TrimSpace(lines[i+1]))
		found = len(args) == 3 && args[0] == "args" && args[1] == "=" && args[2] == path &&
			strings.TrimSpace(lines[i+2]) == "driver = passwd-file" && strings.TrimSpace(lines[i+3]) == "}"
		if !found {
			return false
		}
	}
	return found
}

func dovecotPasswdFileReset(path string, doveadm func(context.Context, ...string) error) func(context.Context, string) error {
	var mutex sync.Mutex
	return func(ctx context.Context, mailbox string) error {
		mutex.Lock()
		defer mutex.Unlock()
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || (info.Mode().Perm() != 0600 && info.Mode().Perm() != 0640) ||
			info.Size() > 1024*1024 {
			return errors.New("Dovecot credential file must be a regular private file")
		}
		original, exists, err := readSenderAccess(path)
		if err != nil || !exists {
			return errors.New("Dovecot credential file is unavailable")
		}
		lines := strings.Split(string(original), "\n")
		index := -1
		for i, line := range lines {
			user, _, ok := strings.Cut(line, ":")
			if !ok || !strings.EqualFold(user, mailbox) {
				continue
			}
			if index != -1 || user != mailbox {
				return errors.New("ambiguous Dovecot mailbox")
			}
			index = i
		}
		if index == -1 {
			return errors.New("mailbox is missing from Dovecot credential file")
		}
		fields := strings.Split(lines[index], ":")
		if len(fields) < 2 || fields[1] == "" {
			return errors.New("unsupported Dovecot credential entry")
		}
		random := make([]byte, 32)
		if _, err := rand.Read(random); err != nil {
			return errors.New("generate mailbox credential")
		}
		hash := sha256.Sum256([]byte(base64.RawURLEncoding.EncodeToString(random)))
		fields[1] = "{SHA256}" + base64.StdEncoding.EncodeToString(hash[:])
		lines[index] = strings.Join(fields, ":")
		if err := writeSenderAccessAtomically(path, []byte(strings.Join(lines, "\n"))); err != nil {
			return errors.New("update Dovecot credential file")
		}
		cacheErr := doveadm(ctx, "auth", "cache", "flush", mailbox)
		sessionErr := doveadm(ctx, "kick", mailbox)
		if err := errors.Join(cacheErr, sessionErr); err != nil {
			return fmt.Errorf("password reset; Dovecot cache or session revocation failed: %w", err)
		}
		return nil
	}
}

func runDoveadm(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/doveadm", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	err := cmd.Run()
	if doveadmSucceeded(args, err) {
		return nil
	}
	return fmt.Errorf("doveadm: %w", err)
}

// doveadmNoUsersKicked is doveadm's EX_NOUSER exit status. "doveadm kick" returns
// it when the mailbox has no open sessions, which is the outcome revocation wants.
const doveadmNoUsersKicked = 68

func doveadmSucceeded(args []string, err error) bool {
	if err == nil {
		return true
	}
	var exit *exec.ExitError
	return len(args) > 0 && args[0] == "kick" && errors.As(err, &exit) && exit.ExitCode() == doveadmNoUsersKicked
}
