// Command gateway runs the AgentShield security gateway.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/app"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/auth"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/config"
)

func main() {
	cfgPath := flag.String("config", "config.yaml", "path to config file")
	genKey := flag.String("genkey", "", "print a new API key and its sha256 for the given key id, then exit")
	flag.Parse()

	if *genKey != "" {
		k, h, err := auth.Generate(*genKey)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("key:    %s\nsha256: %s\n", k, h)
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(*cfgPath, log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(cfgPath string, log *slog.Logger) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	a, err := app.Build(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer a.Close()

	public := &http.Server{Addr: cfg.Listen, Handler: a.Server.Handler(), ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout: 120 * time.Second}
	admin := &http.Server{Addr: cfg.AdminListen, Handler: a.Server.AdminHandler(), ReadHeaderTimeout: 5 * time.Second}

	errc := make(chan error, 2)
	go func() { errc <- public.ListenAndServe() }()
	go func() { errc <- admin.ListenAndServe() }()
	log.Info("agentshield gateway listening", "addr", cfg.Listen, "admin", cfg.AdminListen)

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = public.Shutdown(shutdownCtx)
	_ = admin.Shutdown(shutdownCtx)
	return nil
}
