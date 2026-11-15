// Package tail follows a log file like `tail -F`: starts at the end (or at a saved
// position), survives rotation and truncation.
package tail

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"syscall"
	"time"
)

// Follow sends each new line of path to out until ctx is cancelled. Missing files are retried.
func Follow(ctx context.Context, path string, out chan<- string) {
	FollowWithOpen(ctx, path, out, func() (*os.File, error) { return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) })
}

func FollowWithOpen(ctx context.Context, path string, out chan<- string, openFile func() (*os.File, error)) {
	lines := make(chan Line)
	go func() {
		defer close(lines)
		followFrom(ctx, path, lines, openFile, nil)
	}()
	for line := range lines {
		select {
		case out <- line.Text:
		case <-ctx.Done():
			for range lines {
			}
			return
		}
	}
}

// Position identifies how far a file has been read.
type Position struct {
	Dev    uint64 `json:"dev"`
	Ino    uint64 `json:"ino"`
	Offset int64  `json:"offset"`
}

// Line is one complete line and the position just after it.
type Line struct {
	Text string
	Pos  Position
}

// FollowFrom resumes at start when it still names the same file and is within its
// size; a file replaced while the agent was stopped is read from its beginning.
// With no saved position it starts at the end, like Follow.
func FollowFrom(ctx context.Context, path string, out chan<- Line, start *Position) {
	followFrom(ctx, path, out, func() (*os.File, error) { return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) }, start)
}

func identity(info os.FileInfo) (uint64, uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Dev), st.Ino
	}
	return 0, 0
}

func followFrom(ctx context.Context, path string, out chan<- Line, openFile func() (*os.File, error), start *Position) {
	var (
		f      *os.File
		r      *bufio.Reader
		info   os.FileInfo
		offset int64
	)
	var dev, ino uint64
	open := func(seekEnd bool) bool {
		nf, err := openFile()
		if err != nil {
			return false
		}
		next, err := nf.Stat()
		if err != nil || !next.Mode().IsRegular() {
			nf.Close()
			return false
		}
		resume := int64(-1)
		if start != nil {
			if d, i := identity(next); d == start.Dev && i == start.Ino && start.Offset <= next.Size() {
				resume = start.Offset
			} else {
				resume = 0
			}
			start = nil
		}
		if resume >= 0 {
			if _, err := nf.Seek(resume, io.SeekStart); err != nil {
				nf.Close()
				return false
			}
			offset = resume
		} else if seekEnd {
			end, err := nf.Seek(0, io.SeekEnd)
			if err != nil {
				nf.Close()
				return false
			}
			offset = end
		} else {
			offset = 0
		}
		if f != nil {
			f.Close()
		}
		f, r, info = nf, bufio.NewReader(nf), next
		dev, ino = identity(next)
		return true
	}
	defer func() {
		if f != nil {
			f.Close()
		}
	}()

	opened := open(true)
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	const maxLine = 64 * 1024
	var partial []byte
	discard := false

	for {
		if opened {
			for {
				if ctx.Err() != nil {
					return
				}
				line, err := r.ReadSlice('\n')
				offset += int64(len(line))
				if len(partial)+len(line) > maxLine {
					discard = true
				}
				if !discard {
					partial = append(partial, line...)
				}
				if errors.Is(err, bufio.ErrBufferFull) {
					continue
				}
				if err != nil {
					break
				}
				if !discard {
					select {
					case out <- Line{Text: string(partial[:len(partial)-1]), Pos: Position{Dev: dev, Ino: ino, Offset: offset}}:
					case <-ctx.Done():
						return
					}
				}
				partial, discard = partial[:0], false
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}

		if !opened {
			opened = open(false)
			continue
		}
		// Rotation: the path now points to a different file. Truncation: file got smaller.
		if current, err := os.Stat(path); err == nil && !os.SameFile(current, info) {
			if previous, err := f.Stat(); err == nil && previous.Size() > offset {
				continue
			}
			if open(false) {
				partial, discard = partial[:0], false
			}
		} else if st, err := f.Stat(); err == nil && st.Size() < offset {
			if _, err := f.Seek(0, io.SeekStart); err == nil {
				r.Reset(f)
				offset = 0
				partial, discard = partial[:0], false
			}
		}
	}
}
