package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/storage"
)

const maxIntegrityEntries = 2048

type fileFingerprint struct {
	Mode     fs.FileMode `json:"mode"`
	Size     int64       `json:"size,omitempty"`
	Digest   string      `json:"digest,omitempty"`
	Modified int64       `json:"modified,omitempty"`
}

func (a *Agent) fileIntegrityLoop(ctx context.Context) {
	path := filepath.Join(a.cfg.StatePath, "integrity-"+a.serverID+".json")
	excluded := append([]string{a.cfg.StatePath, a.cfg.TokenPath}, a.cfg.FileIntegrity.Exclude...)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := checkIntegrity(ctx, path, a.cfg.FileIntegrity.Paths, excluded, a.push); err != nil && ctx.Err() == nil {
			slog.Warn("file integrity scan", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func checkIntegrity(ctx context.Context, path string, roots, excluded []string, push func(model.Event) bool) error {
	type baseline struct {
		Scope    string
		Revision string
		Files    map[string]fileFingerprint
	}
	settings, _ := json.Marshal([][]string{roots, excluded})
	scope := fmt.Sprintf("%x", sha256.Sum256(settings))
	var previous baseline
	f, err := openIntegrityBaseline(path)
	if err == nil {
		info, statErr := f.Stat()
		if statErr != nil || !info.Mode().IsRegular() || !privateIntegrityBaseline(info) {
			f.Close()
			return errors.New("file integrity baseline must be a private regular file")
		}
		data, readErr := io.ReadAll(io.LimitReader(f, 12*1024*1024+1))
		f.Close()
		if readErr != nil || len(data) > 12*1024*1024 || json.Unmarshal(data, &previous) != nil ||
			previous.Revision == "" || previous.Files == nil || len(previous.Files) > maxIntegrityEntries {
			return errors.New("invalid file integrity baseline")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("open file integrity baseline: %w", err)
	}
	current, err := scanIntegrity(ctx, roots, excluded)
	if err != nil {
		return err
	}
	if previous.Scope == scope {
		paths := make(map[string]struct{}, len(previous.Files)+len(current))
		for name := range previous.Files {
			paths[name] = struct{}{}
		}
		for name := range current {
			paths[name] = struct{}{}
		}
		names := make([]string, 0, len(paths))
		for name := range paths {
			names = append(names, name)
		}
		sort.Strings(names)
		changed := false
		for _, name := range names {
			before, wasPresent := previous.Files[name]
			after, present := current[name]
			if before == after && wasPresent == present {
				continue
			}
			changed = true
			change := "modified"
			switch {
			case !wasPresent:
				change = "created"
			case !present:
				change = "deleted"
			case before.Mode != after.Mode && before.Mode.Type() == after.Mode.Type() &&
				before.Digest == after.Digest && before.Size == after.Size && before.Modified == after.Modified:
				change = "permissions"
			}
			identity, _ := json.Marshal([]any{previous.Revision, name, before, after})
			id := sha256.Sum256(identity)
			event := model.Event{
				ID: hex.EncodeToString(id[:]), Ts: time.Now().UTC(), Module: "server", Type: model.TypeFileChanged, Severity: "info",
				Attrs: map[string]string{"path": name, "change": change,
					"previousMode": before.Mode.String(), "mode": after.Mode.String()},
			}
			if ctx.Err() != nil || !push(event) {
				return errors.New("file integrity change could not be queued")
			}
		}
		if !changed {
			return nil
		}
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".integrity-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(baseline{scope, newID(), current})
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := storage.Move(file.Name(), path, true); err != nil {
		return err
	}
	return syncJournal(filepath.Dir(path))
}

func scanIntegrity(ctx context.Context, roots, excluded []string) (map[string]fileFingerprint, error) {
	files := make(map[string]fileFingerprint)
	remaining := int64(64 * 1024 * 1024)
	for _, path := range roots {
		if err := scanIntegrityRoot(ctx, path, excluded, files, &remaining); err != nil {
			return nil, err
		}
	}
	return files, nil
}

func scanIntegrityRoot(ctx context.Context, path string, excluded []string, files map[string]fileFingerprint, remaining *int64) error {
	root, err := openIntegrityRoot(filepath.Dir(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), filepath.Base(path), func(name string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if errors.Is(walkErr, fs.ErrNotExist) && entry == nil && name == filepath.Base(path) {
			return nil
		}
		if walkErr != nil {
			return walkErr
		}
		absolute := filepath.Join(filepath.Dir(path), name)
		for _, skip := range excluded {
			if skip != "" && withinIntegrityScope(absolute, skip) {
				if entry.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
		}
		if _, duplicate := files[absolute]; duplicate {
			return nil
		}
		if len(files) >= maxIntegrityEntries || len(absolute) > 4096 {
			return errors.New("file integrity scan exceeded path limits")
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		skip, err := skipIntegrityEntry(absolute, info)
		if err != nil {
			return err
		}
		if skip {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		fingerprint := fileFingerprint{Mode: info.Mode()}
		if info.Mode().IsRegular() {
			fingerprint.Size = info.Size()
			if info.Size() <= 4*1024*1024 {
				if info.Size() > *remaining {
					return errors.New("file integrity scan exceeded content budget")
				}
				*remaining -= info.Size()
				file, err := openIntegrityInput(root, name)
				if err != nil {
					return err
				}
				opened, statErr := file.Stat()
				if statErr != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
					file.Close()
					return errors.New("file integrity source changed during scan")
				}
				hash := sha256.New()
				size, readErr := io.Copy(hash, io.LimitReader(file, info.Size()+1))
				end, endErr := file.Stat()
				file.Close()
				if readErr != nil || endErr != nil || size != info.Size() || !end.ModTime().Equal(info.ModTime()) || end.Mode() != info.Mode() {
					return errors.New("file integrity source changed during read")
				}
				fingerprint.Digest = hex.EncodeToString(hash.Sum(nil))
			} else {
				fingerprint.Modified = info.ModTime().UnixNano()
			}
		}
		files[absolute] = fingerprint
		return nil
	})
}
