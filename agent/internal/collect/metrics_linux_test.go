package collect

import "testing"

func TestHeartbeatWindowAverage(t *testing.T) {
	var window Window
	window.Add(Snapshot{CPUPct: 10, MemPct: 40, DiskPct: 82, Load1: 0.25, UptimeSec: 15})
	window.Add(Snapshot{CPUPct: 30, MemPct: 50, DiskPct: 84, Load1: 0.75, UptimeSec: 30})
	want := Snapshot{CPUPct: 20, MemPct: 45, DiskPct: 83, Load1: 0.5, UptimeSec: 30}
	if got := window.Average(); got != want {
		t.Fatalf("average = %+v, want %+v", got, want)
	}
}
