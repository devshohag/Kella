// Package collect reads basic host metrics from /proc and statfs (SPEC §8.4).
package collect

import (
	"fmt"
	"runtime"
)

type Snapshot struct {
	CPUPct    float64
	MemPct    float64
	DiskPct   float64
	Load1     float64
	UptimeSec int64
}

// Window accumulates samples for one heartbeat in constant space.
type Window struct {
	sum   Snapshot
	count float64
}

func (w *Window) Add(s Snapshot) {
	w.sum.CPUPct += s.CPUPct
	w.sum.MemPct += s.MemPct
	w.sum.DiskPct += s.DiskPct
	w.sum.Load1 += s.Load1
	w.sum.UptimeSec = s.UptimeSec
	w.count++
}

func (w Window) Average() Snapshot {
	if w.count == 0 {
		return Snapshot{}
	}
	return Snapshot{
		CPUPct:    round1(w.sum.CPUPct / w.count),
		MemPct:    round1(w.sum.MemPct / w.count),
		DiskPct:   round1(w.sum.DiskPct / w.count),
		Load1:     w.sum.Load1 / w.count,
		UptimeSec: w.sum.UptimeSec,
	}
}

type CPUSampler struct{ prevIdle, prevTotal uint64 }

// CPUPct returns usage since the previous call (0 on the first call).
func (s *CPUSampler) CPUPct() float64 {
	idle, total, err := readCPU()
	if err != nil {
		return 0
	}
	defer func() { s.prevIdle, s.prevTotal = idle, total }()
	if s.prevTotal == 0 || total <= s.prevTotal || idle < s.prevIdle || idle-s.prevIdle > total-s.prevTotal {
		return 0
	}
	dIdle, dTotal := float64(idle-s.prevIdle), float64(total-s.prevTotal)
	return round1(100 * (1 - dIdle/dTotal))
}

func Take(s *CPUSampler) Snapshot {
	return Snapshot{
		CPUPct:    s.CPUPct(),
		MemPct:    memPct(),
		DiskPct:   diskPct(systemVolume()),
		Load1:     load1(),
		UptimeSec: uptime(),
	}
}

func (s Snapshot) Attrs() map[string]string {
	attrs := map[string]string{
		"cpuPct":    fmt.Sprint(s.CPUPct),
		"memPct":    fmt.Sprint(s.MemPct),
		"diskPct":   fmt.Sprint(s.DiskPct),
		"uptimeSec": fmt.Sprint(s.UptimeSec),
	}
	if runtime.GOOS == "linux" {
		attrs["load1"] = fmt.Sprint(s.Load1)
	}
	return attrs
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }
