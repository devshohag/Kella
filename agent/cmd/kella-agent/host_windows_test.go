package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func TestServiceHandlesStopAndReportsFailures(t *testing.T) {
	for _, fail := range []bool{false, true} {
		requests := make(chan svc.ChangeRequest, 1)
		statuses := make(chan svc.Status, 5)
		result := make(chan uint32, 1)
		host := serviceHost{run: func(ctx context.Context) error {
			if fail {
				return errors.New("fixture startup failure")
			}
			<-ctx.Done()
			return nil
		}}
		go func() { _, code := host.Execute(nil, requests, statuses); result <- code }()
		waitForServiceStatus(t, statuses, svc.StartPending)
		waitForServiceStatus(t, statuses, svc.Running)
		if !fail {
			requests <- svc.ChangeRequest{Cmd: svc.Interrogate}
			waitForServiceStatus(t, statuses, svc.Running)
			requests <- svc.ChangeRequest{Cmd: svc.Stop}
			waitForServiceStatus(t, statuses, svc.StopPending)
		}
		select {
		case code := <-result:
			if (code != 0) != fail {
				t.Fatalf("unexpected service exit code %d", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("service failed to stop")
		}
	}
}

func waitForServiceStatus(t *testing.T, statuses <-chan svc.Status, expected svc.State) {
	t.Helper()
	select {
	case status := <-statuses:
		if expected != status.State {
			t.Fatalf("expected %v, got %v", expected, status)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("service did not report %v", expected)
	}
}
