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
	"strings"
	"syscall"
	"time"

	"jangada/internal/account"
	"jangada/internal/api"
	"jangada/internal/app"
	"jangada/internal/deploy"
	"jangada/internal/notify"
	"jangada/internal/schedule"
	"jangada/internal/session"
	"jangada/internal/store"
	"jangada/internal/web"
)

func main() {
	run, args := serve, os.Args[1:]
	if len(args) > 0 {
		run, args = commands[args[0]], args[1:]
	}
	if run == nil {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := run(args); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

const usage = `usage:
  jangada                                      runs the server
  jangada health                               asks the server whether it works
  jangada import                               reads a dump of a Coolify database from the standard input
  jangada check:deployment-queue [--seconds=3600] [--force]
                                               finds old deployments that never ended, and fails them
  jangada cleanup:deployment-queue --team-id=N fails the active deployments of a team
  jangada services:delete                      asks which resources to delete
  jangada user:allow-sso-link EMAIL [--force]  lets the next SSO sign-in take over an invited account
`

var commands = map[string]func(args []string) error{
	"services:delete":          deleteServices,
	"health":                   health,
	"import":                   importCoolify,
	"check:deployment-queue":   checkDeploymentQueue,
	"cleanup:deployment-queue": cleanupDeploymentQueue,
	"user:allow-sso-link":      allowSSOLink,
}

// health is for the health check of the container, which has no other program.
func health([]string) error {
	res, err := http.Get("http://127.0.0.1" + app.ConfigFromEnv().Listen + "/api/health")
	if err == nil && res.StatusCode != 200 {
		err = errors.New(res.Status)
	}
	return err
}

// importCoolify takes over the data of a Coolify: "pg_dump --data-only -U coolify coolify | jangada import".
func importCoolify([]string) error {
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
	server := &http.Server{Addr: a.Listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	if err := deploy.Recover(a); err != nil {
		return err
	}
	stopSchedule := schedule.Start(context.Background(), a)
	defer stopSchedule()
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

func allowSSOLink(args []string) error {
	force := slices.Contains(args, "--force")
	args = slices.DeleteFunc(args, func(arg string) bool { return arg == "--force" })
	if len(args) != 1 {
		return errors.New("give one email address")
	}
	email, c := args[0], app.ConfigFromEnv()
	db, err := store.Open(c.Database(), c.AppKey)
	if err != nil {
		return err
	}
	defer db.Close()
	a := &app.App{DB: db}
	session.New(a)
	err = account.AllowSSOLink(a, email, func(address string) bool {
		fmt.Printf("This removes the password, passkeys, two-factor authentication, sessions, and API tokens of %s, and the other members and pending invitations of its personal team.\n", address)
		fmt.Println("Do this only when you know that the owner of this email address asks for it.")
		if force {
			return true
		}
		fmt.Print("Continue? [y/N] ")
		var answer string
		fmt.Scanln(&answer)
		return strings.EqualFold(answer, "yes") || strings.EqualFold(answer, "y")
	})
	if err == nil {
		fmt.Printf("The next SSO sign-in of %s links this account.\n", strings.ToLower(strings.TrimSpace(email)))
	}
	return err
}
