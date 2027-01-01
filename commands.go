package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/account"
	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/database"
	"github.com/zontaggio/lighter/internal/deploy"
	"github.com/zontaggio/lighter/internal/oauth"
	"github.com/zontaggio/lighter/internal/schedule"
	"github.com/zontaggio/lighter/internal/server"
	"github.com/zontaggio/lighter/internal/session"
	"github.com/zontaggio/lighter/internal/store"
)

const usage = `usage: lighter [command]
Without a command it runs the server. The other commands:

  cleanup:names [--model=Project] [--dry-run | --force] [--backup]
  cleanup:unreachable-servers queue the seven-day check
  traefik:check-version queue proxy version checks
  servers:close-data-directory [--dry-run]
  app:update-channel CHANNEL
                            switches to stable, preview or nightly
  scheduled:dispatch [--type=backups|tasks|volume-backups|docker-cleanups]
                            queues due schedules once
  logs:scheduled [--date=YYYY-MM-DD] [--lines=50] [--errors | --all] [--follow]
    [--task-id=N | --backup-id=N] [--task-name=text | --backup-name=text]
    [--hourly | --daily | --weekly | --monthly | --frequency=cron]
                            shows backup and task delivery history
  scheduled:diagnostics [--type=all] [--server=ID]
                            shows schedules, due times and open deliveries
  schedule:run-manual [--type=all|tasks|backups] [--frequency=EXPR] [--chunk=5] [--delay=30] [--max=N] [--dry-run]
                            queues enabled jobs in batches
  health                    asks the server whether it works
  import                    reads a dump of a Coolify database from the standard input
  root:check                says how to sign in, or why the root account was not created
  root:change-email         reads the new email address of the root user from the standard input
  root:reset-password       reads the new password of the root user, twice, from the standard input
  app-key:reencrypt [--dry-run | --force]
                            encrypts all secrets with APP_KEY that a key of APP_PREVIOUS_KEYS still encrypts
  oauth:rekey PROVIDER --from=OLD [--to=NEW] [--force]
                            keeps the linked accounts when a sign-in provider gets a new address
  user:allow-sso-link EMAIL [--force]
                            lets the next SSO sign-in take over an invited account
  admin:delete-user EMAIL [--dry-run] [--delete-resources] [--auto-confirm]
                            deletes a user and the teams that only this user has
  services:delete           asks which resources to delete
  running-deployments [--all] show active counts, with optional deployment details
  check:deployment-queue [--seconds=3600] [--force]
                            finds old deployments that never ended, and fails them
  cleanup:deployment-queue --team-id=N
                            fails the active deployments of a team
`

var commands = map[string]func(args []string) error{
	"running-deployments":          runningDeployments,
	"cleanup:names":                maintenance("cleanup:names"),
	"cleanup:database":             scheduled("cleanup:database"),
	"cleanup:unreachable-servers":  maintenance("cleanup:unreachable-servers"),
	"traefik:check-version":        maintenance("traefik:check-version"),
	"servers:close-data-directory": maintenance("servers:close-data-directory"),
	"health":                       health,
	"logs:scheduled":               scheduled("logs:scheduled"),
	"app:update-channel":           scheduled("app:update-channel"),
	"scheduled:dispatch":           scheduled("scheduled:dispatch"),
	"scheduled:diagnostics":        scheduled("scheduled:diagnostics"),
	"schedule:run-manual":          scheduled("schedule:run-manual"),
	"import":                       importCoolify,
	"root:check":                   rootCheck,
	"root:change-email":            rootChange("email"),
	"root:reset-password":          rootChange("password"),
	"app-key:reencrypt":            reencrypt,
	"oauth:rekey":                  rekey,
	"user:allow-sso-link":          allowSSOLink,
	"admin:delete-user":            adminDeleteUser,
	"services:delete":              deleteServices,
	"check:deployment-queue":       checkDeploymentQueue,
	"cleanup:deployment-queue":     cleanupDeploymentQueue,
}

// health is for the health check of the container, which has no other program.
func health([]string) error {
	host, port, err := net.SplitHostPort(app.ConfigFromEnv().Listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	res, err := http.Get("http://" + net.JoinHostPort(host, port) + "/api/health")
	if err == nil && res.StatusCode != 200 {
		err = errors.New(res.Status)
	}
	return err
}

// importCoolify takes over the data of a Coolify: "pg_dump --data-only -U coolify coolify | lighter import".
func importCoolify([]string) error {
	c := app.ConfigFromEnv()
	if _, err := os.Lstat(c.Database()); err == nil {
		return errors.New("target database already exists: import into a new data directory")
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(c.DataDir, 0700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(c.DataDir, ".import-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	staging := c
	staging.DataDir = tmp
	db, err := store.Open(staging.Database(), c.AppKey)
	if err != nil {
		return err
	}
	counts, err := db.Import(os.Stdin)
	closeErr := db.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Link(staging.Database(), c.Database()); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(counts)) {
		if err == nil {
			fmt.Println(counts[name], name)
		}
	}
	return err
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

// rootCheck ends the installation: without it, a refused password shows only in the log.
func rootCheck([]string) error {
	c := app.ConfigFromEnv()
	db, err := store.Open(c.Database(), c.AppKey)
	if err != nil {
		return err
	}
	defer db.Close()
	data, problems := app.RootAccount()
	if u := db.Find("users", 0); u != nil {
		fmt.Println("Sign in as " + u.Str("email") + ".")
	} else if data != nil {
		return errors.New("the root account was not created. " + strings.Join(problems, " "))
	} else {
		fmt.Println("There is no account yet. Open /register now: the first visitor becomes the administrator.")
	}
	return nil
}

func rootChange(field string) func([]string) error {
	return func(args []string) error {
		if len(args) != 0 {
			return errors.New("read the new value from standard input")
		}
		c := app.ConfigFromEnv()
		db, err := store.Open(c.Database(), c.AppKey)
		if err != nil {
			return err
		}
		defer db.Close()
		u := db.Find("users", 0)
		if u == nil {
			return errors.New("Root user not found. Create the root account in the browser first.")
		}
		if info, err := os.Stdin.Stat(); field == "password" && err == nil && info.Mode()&os.ModeCharDevice != 0 {
			return errors.New("pipe the password twice on separate lines to avoid displaying it")
		}
		in := bufio.NewScanner(os.Stdin)
		fmt.Fprintln(os.Stderr, "Give me a new "+field+" for root user:")
		if !in.Scan() || in.Text() == "" {
			return errors.New("missing " + field)
		}
		value := in.Text()
		if field == "password" {
			if !in.Scan() || in.Text() != value {
				return errors.New("Passwords do not match.")
			}
			value = app.HashPassword(value)
		} else {
			value = strings.ToLower(strings.TrimSpace(value))
			if len(value) > 255 || !account.ValidEmail(value) || db.Exists("users", "id!=0 AND lower(email)=?", value) {
				return errors.New("invalid or unavailable email address")
			}
		}
		session.New(&app.App{DB: db}) // ends the sessions of the user after a new password
		db.Update(u, map[string]any{field: value})
		fmt.Println("Root " + field + " updated successfully.")
		return nil
	}
}

func reencrypt(args []string) error {
	dry := slices.Contains(args, "--dry-run")
	if !dry && !slices.Contains(args, "--force") {
		fmt.Println("Re-encrypt all stored secrets with the current APP_KEY? [y/N]")
		var answer string
		if fmt.Scanln(&answer); answer != "y" && answer != "yes" {
			return errors.New("cancelled")
		}
	}
	c := app.ConfigFromEnv()
	db, err := store.Open(c.Database(), c.AppKey)
	if err != nil {
		return err
	}
	defer db.Close()
	n, err := db.Reencrypt(os.Getenv("APP_PREVIOUS_KEYS"), dry)
	if err == nil {
		fmt.Println("Values using previous keys:", n)
	}
	return err
}

func rekey(args []string) error {
	if len(args) == 0 {
		return errors.New("give a provider")
	}
	name := args[0]
	flags := flag.NewFlagSet("oauth:rekey", flag.ContinueOnError)
	from, to := flags.String("from", "", "previous instance"), flags.String("to", "", "new instance")
	force := flags.Bool("force", false, "skip confirmation")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	c := app.ConfigFromEnv()
	db, err := store.Open(c.Database(), c.AppKey)
	if err != nil {
		return err
	}
	defer db.Close()
	key := func(raw string) string {
		raw = strings.TrimSpace(raw)
		if raw == "" || name == "oidc" {
			return raw
		}
		return oauth.Issuer(name, raw, raw)
	}
	a, b := key(*from), key(*to)
	if *to == "" {
		if r := db.One("oauth_settings", "provider=?", name); r != nil {
			b = oauth.Issuer(name, r.Str("base_url"), r.Str("tenant"))
		}
	}
	if a == "" || b == "" {
		return errors.New("Could not determine the instance key. Pass --from and, if the provider is not configured, --to.")
	}
	count := db.Count("oauth_identities", "provider=? AND issuer=?", name, a)
	if count == 0 || a == b {
		return nil
	}
	if !*force {
		fmt.Printf("Move %d %s identities from %s to %s? [y/N] ", count, name, a, b)
		var answer string
		if fmt.Scanln(&answer); answer != "y" && answer != "yes" {
			return errors.New("cancelled")
		}
	}
	return db.Tx(func(d *store.DB) error {
		if d.Exists("oauth_identities", "provider=? AND issuer=? AND provider_user_id IN (SELECT provider_user_id FROM oauth_identities WHERE provider=? AND issuer=?)", name, b, name, a) {
			return errors.New("identities already exist under " + b + ". Nothing was changed.")
		}
		d.Exec("UPDATE oauth_identities SET issuer=?,updated_at=? WHERE provider=? AND issuer=?", b, store.Now(), name, a)
		return nil
	})
}

// Use the same ownership transfers, session cleanup and blockers as the
// instance administrator's user list.
func adminDeleteUser(args []string) (err error) {
	if len(args) == 0 {
		return errors.New("give an email address")
	}
	for _, v := range args[1:] {
		if !slices.Contains([]string{"--dry-run", "--auto-confirm", "--delete-resources"}, v) {
			return errors.New("unknown option " + v)
		}
	}
	a, err := app.New(app.ConfigFromEnv())
	if err != nil {
		return err
	}
	defer a.Close()
	api.New(a)
	db := a.DB
	u := db.One("users", "lower(email)=?", strings.ToLower(args[0]))
	if u == nil {
		return errors.New("user not found")
	}
	fmt.Println("Account:", u.Str("email"))
	for _, r := range db.Rows("SELECT t.name,m.role FROM teams t JOIN team_user m ON m.team_id=t.id WHERE m.user_id=?", u.ID()) {
		fmt.Println(r[0], r[1])
	}
	confirmed := func(question string) bool {
		if slices.Contains(args, "--auto-confirm") {
			return true
		}
		fmt.Println(question, "[y/N]")
		var answer string
		fmt.Scanln(&answer)
		return answer == "y" || answer == "yes"
	}
	teams, servers, resources := account.OwnedAlone(db, u.ID())
	for _, r := range slices.Concat(resources, servers) {
		fmt.Printf("Only this user can reach: %s (%s, %s)\n", r.Str("name"), r.T.Name, r.UUID())
	}
	dry := slices.Contains(args, "--dry-run")
	if slices.Contains(args, "--delete-resources") && !dry && len(teams) > 0 {
		if !confirmed("Permanently delete these resources with their containers and volumes, and remove the servers?") {
			return errors.New("cancelled")
		}
		if n := deleteOwned(a, teams, servers, resources); n > 0 {
			fmt.Printf("The running instance now deletes %d resources and servers. Run this command again when it is done.\n", n)
			return nil
		}
	}
	why := account.AccountBlockers(db, u)
	if dry {
		if len(why) > 0 {
			fmt.Println("Before the deletion:", strings.Join(why, " "))
		}
		return nil
	}
	if len(why) > 0 {
		return errors.New(strings.Join(why, " "))
	}
	if !confirmed("Permanently delete this account, its sessions, tokens and unshared teams?") {
		return errors.New("cancelled")
	}
	defer func() {
		if e := recover(); e != nil {
			if p, ok := e.(*app.Problem); ok {
				err = errors.New(store.String(p.Body["message"]))
				return
			}
			panic(e)
		}
	}()
	account.DeleteUser(a, db, u)
	return nil
}

// deleteOwned lets the running instance delete everything in these teams. It returns what is not gone yet, and removes
// the empty projects and the Git sources when nothing is left.
func deleteOwned(a *app.App, teams []int64, servers, resources []*store.Row) int {
	db := a.DB
	for _, r := range resources {
		if r.Null("deleted_at") {
			db.Delete(r)
			a.Jobs.PushOnce(fmt.Sprintf("cleanup:%s:%d", r.T.Name, r.ID()), "delete_resource", map[string]any{"table": r.T.Name, "id": r.ID()})
		}
	}
	for _, r := range servers {
		if r.Null("deleted_at") {
			db.Delete(r)
			a.Jobs.Push("delete_server", map[string]any{"server": r.ID()})
		}
	}
	if n := len(servers) + len(resources); n > 0 {
		return n
	}
	for _, team := range teams {
		for _, table := range []string{"projects", "github_apps", "gitlab_apps", "gitea_apps"} {
			for _, r := range db.All(table, "team_id=?", team) {
				if table == "projects" || !r.Bool("is_system_wide") {
					db.Delete(r)
				}
			}
		}
	}
	return 0
}

func deleteServices(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: lighter services:delete")
	}
	a, err := app.New(app.ConfigFromEnv())
	if err != nil {
		return err
	}
	defer a.Close()
	api.New(a)
	return selectDeletion(a, os.Stdin, os.Stdout)
}

func selectDeletion(a *app.App, in io.Reader, out io.Writer) error {
	reader := bufio.NewScanner(in)
	ask := func(prompt string) string {
		fmt.Fprintln(out, prompt)
		if !reader.Scan() {
			return ""
		}
		return strings.TrimSpace(reader.Text())
	}
	kind := strings.ToLower(ask("Delete which kind of resource? Application, Database, Service or Server"))
	tables := map[string][]string{"application": {"applications"}, "database": access.DatabaseTables, "service": {"services"}, "server": {"servers"}}[kind]
	if tables == nil {
		return errors.New("unknown resource type")
	}
	var choices []*store.Row
	for _, table := range tables {
		for _, r := range a.DB.All(table, "id > 0 ORDER BY id") {
			choices = append(choices, r)
			fmt.Fprintf(out, "%d. %s (%s, %s)\n", len(choices), r.Str("name"), table, r.UUID())
		}
	}
	if len(choices) == 0 {
		fmt.Fprintln(out, "No resources to delete.")
		return nil
	}
	var selected []*store.Row
	for _, choice := range strings.Split(ask("Enter the numbers to delete, separated by commas."), ",") {
		i, err := strconv.Atoi(strings.TrimSpace(choice))
		if err != nil || i < 1 || i > len(choices) {
			return errors.New("invalid selection")
		}
		if !slices.Contains(selected, choices[i-1]) {
			selected = append(selected, choices[i-1])
		}
	}
	for _, r := range selected {
		if !strings.EqualFold(ask("Delete "+r.Str("name")+" ("+r.UUID()+")? Type yes to confirm."), "yes") {
			break
		}
		if r.T.Name == "servers" {
			a.DB.Delete(r)
			a.Jobs.Push("delete_server", map[string]any{"server": r.ID()})
		} else {
			a.Jobs.Push("delete_resource", map[string]any{"table": r.T.Name, "id": r.ID()})
		}
	}
	return reader.Err()
}

func checkDeploymentQueue(args []string) error   { return deploymentQueue(args, false) }
func cleanupDeploymentQueue(args []string) error { return deploymentQueue(args, true) }
func deploymentQueue(args []string, cleanup bool) error {
	flags := flag.NewFlagSet("deployment-queue", flag.ContinueOnError)
	var force bool
	var team, seconds int64
	if cleanup {
		flags.Int64Var(&team, "team-id", -1, "server team ID")
	} else {
		flags.Int64Var(&seconds, "seconds", 3600, "minimum age in seconds")
		flags.BoolVar(&force, "force", false, "fail deployments without prompting")
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || team < 0 || seconds < 0 || seconds > int64((1<<63-1)/time.Second) {
		return errors.New("invalid deployment queue options")
	}
	a, err := app.New(app.ConfigFromEnv())
	if err != nil {
		return err
	}
	defer a.Close()
	deploy.Register(a)
	ctx := context.Background()
	if cleanup {
		deploy.CleanupQueue(ctx, a, team)
		return nil
	}
	ids := deploy.CheckQueue(ctx, a, time.Duration(seconds)*time.Second, false)
	if len(ids) == 0 {
		fmt.Printf("No deployments found in the last %d seconds.\n", seconds)
		return nil
	}
	fmt.Printf("Found %d deployments created in the last %d seconds.\n", len(ids), seconds)
	in := bufio.NewScanner(os.Stdin)
	for _, id := range ids {
		fmt.Printf("Deployment %d created at %v is older than %d seconds. Setting status to failed.\n", id, a.DB.Value("SELECT created_at FROM application_deployment_queues WHERE id=?", id), seconds)
		if !force {
			fmt.Print("Do you want to cancel this deployment? [Y/n] ")
			if !in.Scan() {
				return in.Err()
			}
			switch strings.ToLower(strings.TrimSpace(in.Text())) {
			case "", "y", "yes":
			default:
				continue
			}
		}
		deploy.FailStale(ctx, a, id)
	}
	return nil
}

func scheduled(name string) func([]string) error {
	return func(argv []string) error {
		a, err := app.New(app.ConfigFromEnv())
		if err != nil {
			return err
		}
		defer a.Close()
		schedule.Register(a)
		database.Register(a)
		server.Register(a)
		return schedule.Command(a, name, argv, os.Stdout)
	}
}

func maintenance(name string) func([]string) error {
	return func(args []string) error {
		a, err := app.New(app.ConfigFromEnv())
		if err != nil {
			return err
		}
		defer a.Close()
		flags := flag.NewFlagSet(name, flag.ContinueOnError)
		invalid := fmt.Errorf("invalid arguments for %s", name)
		switch name {
		case "cleanup:names":
			model := flags.String("model", "", "model name")
			dry := flags.Bool("dry-run", false, "preview")
			force := flags.Bool("force", false, "apply")
			backup := flags.Bool("backup", false, "backup before changes")
			if flags.Parse(args) != nil || flags.NArg() != 0 {
				return invalid
			}
			models := strings.Fields("Project Environment Application Service Server Team StandalonePostgresql StandaloneMysql StandaloneRedis StandaloneMongodb StandaloneMariadb StandaloneKeydb StandaloneDragonfly StandaloneClickhouse StandaloneSqlite S3Storage Tag PrivateKey ScheduledTask")
			if *model != "" && !slices.Contains(models, *model) {
				return invalid
			}
			if !*dry && !*force {
				fmt.Print("Clean names? [y/N] ")
				answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
				if !strings.EqualFold(strings.TrimSpace(answer), "y") {
					return nil
				}
			}
			if *backup && !*dry {
				a.DB.Exec("VACUUM INTO ?", a.Database()+".names-"+strconv.FormatInt(time.Now().UnixNano(), 10))
			}
			bad := regexp.MustCompile(`[^\pL\pM\pN\s_.@/&()#,:+-]+`)
			for _, m := range models {
				if *model != "" && *model != m {
					continue
				}
				for _, r := range a.DB.All(app.TableOf(m), "1") {
					old := r.Str("name")
					clean := strings.Join(strings.Fields(bad.ReplaceAllString(old, "")), " ")
					if clean == "" {
						clean = "sanitized-item"
					}
					if clean != old {
						fmt.Printf("%s %d: %q -> %q\n", m, r.ID(), old, clean)
						if !*dry {
							a.DB.Update(r, map[string]any{"name": clean})
						}
					}
				}
			}
		case "servers:close-data-directory":
			dry := flags.Bool("dry-run", false, "list servers")
			if flags.Parse(args) != nil || flags.NArg() != 0 {
				return invalid
			}
			server.Register(a)
			for _, h := range a.DB.All("servers", "user='root'") {
				if server.Transferred(h) {
					continue
				}
				if *dry {
					fmt.Println(h.UUID(), h.Str("name"), h.Str("ip"))
				} else {
					a.Jobs.Push("close_server_data_directory", map[string]any{"server": h.ID()})
				}
			}
		default:
			if len(args) != 0 {
				return invalid
			}
			server.Register(a)
			a.Jobs.Push(map[string]string{"traefik:check-version": "check_traefik_version", "cleanup:unreachable-servers": "cleanup_unreachable_servers"}[name], nil)
		}
		return nil
	}
}

func runningDeployments(args []string) error {
	flags := flag.NewFlagSet("running-deployments", flag.ContinueOnError)
	all := flags.Bool("all", false, "include server names, deployment links and team emails")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	a, err := app.New(app.ConfigFromEnv())
	if err != nil {
		return err
	}
	defer a.Close()
	showRunning(a, os.Stdout, *all, store.Now())
	return nil
}

func showRunning(a *app.App, out io.Writer, all bool, now time.Time) {
	db := a.DB
	host, _ := os.Hostname()
	active := db.All("application_deployment_queues", "status='in_progress' AND (horizon_job_worker IS NULL OR horizon_job_worker=?) ORDER BY id", host)
	var scheduled int
	for _, run := range []struct {
		name             string
		fallback, margin int
	}{{"scheduled_task", 300, 120}, {"scheduled_database_backup", 3600, 120}, {"scheduled_volume_backup", 36000, 0}} {
		for _, r := range db.Rows("SELECT e.created_at,coalesce(s.timeout,?) FROM "+run.name+"_executions e LEFT JOIN "+run.name+"s s ON s.id=e."+run.name+"_id WHERE e.status='running' AND (e.worker_host IS NULL OR e.worker_host=?)", run.fallback, host) {
			if store.ParseTime(store.String(r[0])).After(now.Add(-time.Duration(store.ToInt(r[1])+int64(run.margin)) * time.Second)) {
				scheduled++
			}
		}
	}
	fmt.Fprintf(out, "\n=== Running Deployments ===\nTotal active deployments: %d\nTotal running scheduled jobs: %d\n", len(active), scheduled)
	if !all {
		return
	}
	fmt.Fprintln(out)
	for i, q := range active {
		fmt.Fprintf(out, "Deployment #%d:\n  Application: %s\n  Server: %s\n  Started: %s\n", i+1, q.Str("application_name"), q.Str("server_name"), q.Time("created_at").UTC().Format(time.DateTime))
		if !q.Blank("deployment_url") {
			fmt.Fprintln(out, "  URL:", q.Str("deployment_url"))
		}
		var members []string
		if team, ok := a.TeamOf(db, db.Find("applications", q.Int("application_id"))); ok {
			for _, u := range db.Rows("SELECT email FROM users JOIN team_user ON users.id=team_user.user_id WHERE team_id=? ORDER BY users.id", team) {
				members = append(members, store.String(u[0]))
			}
		}
		if len(members) == 0 {
			members = append(members, "No team members found")
		}
		fmt.Fprintln(out, "  Team members:", strings.Join(members, ", "))
		if !q.Blank("horizon_job_id") {
			fmt.Fprintln(out, "  Horizon Job ID:", q.Str("horizon_job_id"))
		}
		fmt.Fprintln(out)
	}
}
