package collect

import (
	"slices"
	"testing"
	"time"
)

func TestSystemdStateFixtures(t *testing.T) {
	for output, want := range map[string]ServiceState{
		"LoadState=loaded\nActiveState=active\n":      ServiceUp,
		"ActiveState=reloading\nLoadState=loaded\n":   ServiceUp,
		"LoadState=loaded\nActiveState=failed\n":      ServiceDown,
		"LoadState=loaded\nActiveState=inactive\n":    ServiceDown,
		"LoadState=not-found\nActiveState=inactive\n": ServiceUnknown,
		"LoadState=loaded\nActiveState=activating\n":  ServiceUnknown,
		"": ServiceUnknown,
	} {
		if got := parseSystemdState(output); got != want {
			t.Errorf("%q: got %v, want %v", output, got, want)
		}
	}
}

func TestServiceTransitionDebouncesAndRetries(t *testing.T) {
	var transition ServiceTransition
	var events []ServiceState
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	observe := func(seconds int, state ServiceState, queued bool) {
		transition.Observe(now.Add(time.Duration(seconds)*time.Second), state, func(event ServiceState) bool {
			if queued {
				events = append(events, event)
			}
			return queued
		})
	}
	observe(0, ServiceUp, true)
	observe(15, ServiceDown, true)
	observe(30, ServiceUnknown, true)
	for _, seconds := range []int{45, 60, 75, 90} {
		observe(seconds, ServiceDown, true)
	}
	if !slices.Equal(events, []ServiceState{ServiceUp}) {
		t.Fatal("down reported before one minute of continuous observations")
	}
	observe(105, ServiceDown, false)
	observe(120, ServiceDown, true)
	observe(135, ServiceDown, true)
	observe(150, ServiceUp, false)
	observe(165, ServiceUp, true)
	observe(180, ServiceUp, true)
	if !slices.Equal(events, []ServiceState{ServiceUp, ServiceDown, ServiceUp}) {
		t.Fatalf("got transitions %v", events)
	}
}
