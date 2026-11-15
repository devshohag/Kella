// Package queue persists unacknowledged events before they are sent to the cloud.
package queue

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/storage"
)

const MaxBytes int64 = 100 * 1024 * 1024

// Reserve a filesystem block and metadata per event as well as its payload. This also
// bounds the number of directory entries held in memory when scanning the queue.
func storageCost(size int64) int64 { return ((size+4095)/4096)*4096 + 512 }

type Queue struct {
	mu       sync.Mutex
	dir      string
	bytes    int64
	sequence int64
}

type Batch struct {
	Events []model.Event
	files  []string
}

func Open(dir string) (*Queue, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("queue directory: %w", err)
	}
	q := &Queue{dir: dir, sequence: time.Now().UnixNano()}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("scan queue: %w", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".pending-") {
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
				return nil, fmt.Errorf("clean incomplete event: %w", err)
			}
			continue
		}
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("queue stat: %w", err)
		}
		q.bytes += storageCost(info.Size())
		var sequence int64
		if _, err := fmt.Sscanf(entry.Name(), "%d-", &sequence); err == nil && sequence > q.sequence {
			q.sequence = sequence
		}
	}
	return q, nil
}

func (q *Queue) Push(event model.Event) error {
	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode queued event: %w", err)
	}
	if len(data) > 900_000 {
		return fmt.Errorf("event %s exceeds maximum upload size", event.ID)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.bytes+storageCost(int64(len(data))) > MaxBytes {
		return fmt.Errorf("event queue is full (100 MB); event %s not queued", event.ID)
	}
	q.sequence++
	name := fmt.Sprintf("%020d-event.json", q.sequence)
	f, err := os.CreateTemp(q.dir, ".pending-")
	if err != nil {
		return fmt.Errorf("create queued event: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("persist queued event: %w", err)
	}
	if err := storage.Move(tmp, filepath.Join(q.dir, name), false); err != nil {
		return fmt.Errorf("commit queued event: %w", err)
	}
	q.bytes += storageCost(int64(len(data)))
	return nil
}

// Peek never removes events. Bound batches by both count and the API's uncompressed size limit.
func (q *Queue) Peek() (Batch, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	entries, err := os.ReadDir(q.dir)
	if err != nil {
		return Batch{}, fmt.Errorf("read queue: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	batch := Batch{}
	bytes := 0
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(q.dir, entry.Name()))
		if err != nil {
			return Batch{}, fmt.Errorf("read queued event: %w", err)
		}
		if len(batch.Events) > 0 && bytes+len(data) > 900_000 {
			break
		}
		var event model.Event
		if err := json.Unmarshal(data, &event); err != nil {
			return Batch{}, fmt.Errorf("decode queued event %s: %w", entry.Name(), err)
		}
		batch.Events = append(batch.Events, event)
		batch.files = append(batch.files, entry.Name())
		bytes += len(data)
		if len(batch.Events) == 1000 {
			break
		}
	}
	return batch, nil
}

func (q *Queue) Ack(batch Batch) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, name := range batch.files {
		path := filepath.Join(q.dir, name)
		info, err := os.Stat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("stat acknowledged event: %w", err)
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove acknowledged event: %w", err)
		}
		q.bytes -= storageCost(info.Size())
	}
	return nil
}
