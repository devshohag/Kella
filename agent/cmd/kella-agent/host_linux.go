package main

import (
	"context"
	"errors"
	"os/signal"
	"syscall"
)

func runHosted(service bool, run func(context.Context) error) error {
	if service {
		return errors.New("use systemd to host the Linux agent")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return run(ctx)
}
