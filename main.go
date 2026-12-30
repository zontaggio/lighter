// Jangada runs applications, databases, and services on your own servers. It is a rewrite of Coolify in one program.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/web"
)

func main() {
	if len(os.Args) > 1 {
		if os.Args[1] == "health" { // for the health check of the container, which has no other program
			res, err := http.Get("http://127.0.0.1" + app.ConfigFromEnv().Listen + "/api/health")
			if err != nil || res.StatusCode != 200 {
				os.Exit(1)
			}
			return
		}
		fmt.Fprintln(os.Stderr, "usage: jangada [health]")
		os.Exit(2)
	}
	if err := serve(); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func serve() error {
	a, err := app.New(app.ConfigFromEnv())
	if err != nil {
		return err
	}
	defer a.Close()
	s := api.New(a)
	mux := http.NewServeMux()
	mux.Handle("/api/", s)
	mux.Handle("/", web.New(a, s))
	server := &http.Server{Addr: a.Listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	a.Jobs.Start()
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go func() {
		<-stop.Done()
		ctx, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		server.Shutdown(ctx)
	}()
	slog.Info("listening", "address", a.Listen, "version", app.Version)
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	s.FlushUsage()
	return nil
}
