package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

const serviceName = "KellaAgent"

func runHosted(service bool, run func(context.Context) error) error {
	if service {
		return svc.Run(serviceName, serviceHost{run})
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return run(ctx)
}

type serviceHost struct{ run func(context.Context) error }

func (h serviceHost) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	statuses <- svc.Status{State: svc.StartPending, WaitHint: 5000}
	if log, err := eventlog.Open(serviceName); err == nil {
		defer log.Close()
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(serviceWriter{log}, nil)))
		defer slog.SetDefault(previous)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	go func() { finished <- h.run(ctx) }()
	status := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	statuses <- status
	for {
		select {
		case err := <-finished:
			if err != nil {
				slog.Error("Windows service stopped", "err", err)
				return true, 1
			}
			return false, 0
		case request, ok := <-requests:
			if !ok || request.Cmd == svc.Stop || request.Cmd == svc.Shutdown {
				return stopService(cancel, finished, statuses)
			}
			if request.Cmd == svc.Interrogate {
				statuses <- status
			}
		}
	}
}

func stopService(cancel context.CancelFunc, finished <-chan error, statuses chan<- svc.Status) (bool, uint32) {
	status := svc.Status{State: svc.StopPending, WaitHint: 15000, CheckPoint: 1}
	statuses <- status
	cancel()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-finished:
			return false, 0
		case <-ticker.C:
			status.CheckPoint++
			statuses <- status
		}
	}
}

type serviceWriter struct{ log *eventlog.Log }

func (w serviceWriter) Write(message []byte) (int, error) {
	value := strings.TrimSpace(string(message))
	var err error
	switch {
	case strings.Contains(value, " level=ERROR "):
		err = w.log.Error(1, value)
	case strings.Contains(value, " level=WARN "):
		err = w.log.Warning(1, value)
	default:
		err = w.log.Info(1, value)
	}
	return len(message), err
}
