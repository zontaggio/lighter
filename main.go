// Lighter runs applications, databases, and services on your own servers. It is a rewrite of Coolify in one program.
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

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/deploy"
	"github.com/zontaggio/lighter/internal/notify"
	"github.com/zontaggio/lighter/internal/schedule"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/web"
)

func main() {
	slog.SetDefault(app.Logger(os.Stderr))
	run, args := serve, os.Args[1:]
	if len(args) > 0 {
		run, args = commands[args[0]], args[1:]
	}
	if run == nil {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	if len(os.Args) < 2 || os.Args[1] != "health" { // it runs next to a server that starts, which may adopt the database right now
		err = app.ConfigFromEnv().Adopt()
	}
	if err == nil {
		err = run(args)
	}
	if err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func serve([]string) error {
	a, err := app.New(app.ConfigFromEnv())
	if err != nil {
		return err
	}
	defer a.Close()
	s := api.New(a)
	mux := http.NewServeMux()
	mux.Handle("/api/", s)
	mux.Handle("/webhooks/", s.Webhooks())
	mux.Handle("/mcp", s)
	pages := web.New(a, s)
	pages.Mail = func(to, event string, data map[string]string) error { return notify.Mail(a, to, event, data) }
	mux.Handle("/", pages)
	listener := &http.Server{Addr: a.Listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	database.Recover(a) // before the next call, which ends the executions
	if err := deploy.Recover(a); err != nil {
		return err
	}
	server.Recover(a)
	stopSchedule := schedule.Start(context.Background(), a)
	defer stopSchedule()
	a.Jobs.Start()
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	detected := make(chan struct{})
	app.Go("detect public IPs", func() { defer close(detected); a.InitPublicIPs(stop) })
	defer func() { cancel(); <-detected }()
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-stop.Done()
		// Open log pages and terminals do not end by themselves, so the limit is short.
		ctx, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		listener.Shutdown(ctx)
	}()
	slog.Info("listening", "address", a.Listen, "version", app.Version)
	if err := listener.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-drained // ListenAndServe returns when Shutdown starts, but the requests still need the database
	s.FlushUsage()
	return nil
}
