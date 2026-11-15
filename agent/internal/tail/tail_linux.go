// Package tail follows a log file like `tail -F`: starts at the end, survives rotation and truncation.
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
	var (
		f      *os.File
		r      *bufio.Reader
		info   os.FileInfo
		offset int64
	)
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
		if seekEnd {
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
					case out <- string(partial[:len(partial)-1]):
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
