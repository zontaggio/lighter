// Jangada runs applications, databases, and services on your own servers. It is a rewrite of Coolify in one program.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/store"
	"jangada/internal/web"
)

func main() {
	run := serve
	if len(os.Args) > 1 {
		run = commands[os.Args[1]]
	}
	if run == nil {
		fmt.Fprintln(os.Stderr, "usage: jangada           runs the server\n       jangada health    asks the server whether it works\n       jangada import    reads a dump of a Coolify database from the standard input")
		os.Exit(2)
	}
	if err := run(); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

var commands = map[string]func() error{"health": health, "import": importCoolify}

// health is for the health check of the container, which has no other program.
func health() error {
	res, err := http.Get("http://127.0.0.1" + app.ConfigFromEnv().Listen + "/api/health")
	if err == nil && res.StatusCode != 200 {
		err = errors.New(res.Status)
	}
	return err
}

// importCoolify takes over the data of a Coolify: "pg_dump --data-only -U coolify coolify | jangada import".
func importCoolify() error {
	c := app.ConfigFromEnv()
	db, err := store.Open(c.Database(), c.AppKey)
	if err != nil {
		return err
	}
	defer db.Close()
	counts, err := db.Import(os.Stdin)
	for _, name := range slices.Sorted(maps.Keys(counts)) {
		if err == nil {
			fmt.Println(counts[name], name)
		}
	}
	return err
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
	mux.Handle("/webhooks/", s.Webhooks())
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
