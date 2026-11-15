package storage

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func Move(from, to string, replace bool) error {
	source, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	destination, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if replace {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	if err := windows.MoveFileEx(source, destination, flags); err != nil {
		return &os.LinkError{Op: "move", Old: from, New: to, Err: err}
	}
	return nil
}

func Claim(path string) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".claim-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = file.Sync()
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return Move(file.Name(), path, false)
}

// All state commits use MoveFileEx with WRITE_THROUGH. Win32 does not expose
// a general unprivileged FlushFileBuffers operation for directory handles.
func SyncDirectory(string) error { return nil }
