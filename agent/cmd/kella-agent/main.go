// kella-agent runs on customer servers. See docs/SPEC.md §8.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/devshohag/kella/agent/internal/agent"
	"github.com/devshohag/kella/agent/internal/config"
)

func main() {
	cfgPath := flag.String("config", config.DefaultPath(), "path to agent.yaml")
	version := flag.Bool("version", false, "print version and exit")
	service := flag.Bool("service", false, "run under the Windows Service Control Manager")
	replaceCredentials := flag.Bool("replace-credentials", false, "import a credential rotation response from stdin and exit")
	validateConfig := flag.Bool("validate-config", false, "validate configuration without enrolling or starting collectors")
	flag.Parse()

	if *version {
		fmt.Println(agent.Version)
		return
	}
	if *validateConfig {
		if _, err := config.Load(*cfgPath); err != nil {
			fmt.Fprintln(os.Stderr, "Invalid agent configuration.")
			os.Exit(1)
		}
		fmt.Println("Agent configuration is valid.")
		return
	}

	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if err := runHosted(*service, func(ctx context.Context) error {
		return runAgent(ctx, *cfgPath, *replaceCredentials)
	}); err != nil {
		slog.Error("agent stopped", "err", err)
		os.Exit(1)
	}
}

func runAgent(ctx context.Context, cfgPath string, replaceCredentials bool) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if replaceCredentials {
		if err := agent.ReplaceCredentials(cfg.TokenPath, cfg.Actions.CommandPublicKey, os.Stdin); err != nil {
			return fmt.Errorf("replace credentials: %w", err)
		}
		slog.Info("credentials replaced; restart the agent to use them")
		return nil
	}
	a, err := agent.New(cfg)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}

	slog.Info("kella-agent starting", "version", agent.Version, "dryRun", cfg.Actions.DryRun)
	return a.Run(ctx)
}
