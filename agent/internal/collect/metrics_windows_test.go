package collect

import (
	"context"
	"testing"
	"time"

	"github.com/devshohag/kella/agent/internal/parsers"
)

func TestWindowsNativeMetricsAndEventLog(t *testing.T) {
	cpu := &CPUSampler{}
	cpu.CPUPct()
	sample := Take(cpu)
	if RAMMb() <= 0 || sample.UptimeSec <= 0 || sample.DiskPct <= 0 || sample.DiskPct > 100 ||
		sample.MemPct <= 0 || sample.MemPct > 100 || sample.CPUPct < 0 || sample.CPUPct > 100 {
		t.Fatalf("invalid host snapshot: %+v", sample)
	}
	if _, exists := sample.Attrs()["load1"]; exists {
		t.Fatal("Windows published a Unix load average")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	count := 0
	err := ReadWindowsEvents(ctx, "System", "*", true, 3, func(raw string) error {
		count++
		_, err := parsers.ParseWindowsRecord(raw)
		return err
	})
	if err != nil || count == 0 {
		t.Fatalf("native Windows System query: %d records, %v", count, err)
	}
	if status := WindowsLogStatus(ctx, "KellaMissingFixtureChannel"); status != "degraded" {
		t.Fatalf("missing channel status: %s", status)
	}
}
