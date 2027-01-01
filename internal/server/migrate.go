package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

// The import gets this long before its result is asked for; a proxy in front of the target may stop waiting earlier.
const importTimeout = 5 * time.Minute

// Longer than a transfer can run, so a running state older than this was left over by a stopped worker.
const staleMigration = 30 * time.Minute

const migrationTimeout = 25 * time.Minute

var probeInterval, probeAttempts = 15 * time.Second, 20

type gate struct {
	label, message string
	ok, skipped    bool
}

func check(label string, ok bool, message string) gate {
	return gate{label: label, message: message, ok: ok}
}

func migrationChecks(db *store.DB, h *store.Row) []gate {
	deployments := db.Count("application_deployment_queues", "server_id=? AND status IN ('queued','in_progress')", h.ID())
	out := []gate{
		check("the server is not the Lighter host", h.ID() != 0, "The Lighter host (localhost) cannot be transferred between instances."),
		check("this instance manages the server", !Transferred(h), "This server was already transferred to another instance."),
		check("no deployment is queued or running on the server", deployments == 0, fmt.Sprintf("%d deployment(s) on this server are queued or running. Wait until they finish or cancel them, then transfer the server.", deployments)),
		check("no application of the server also runs on another server", !db.Exists("additional_destinations", "server_id=?", h.ID()), "Remove additional destinations before transferring this server."),
	}
	for _, kind := range []string{"database backup", "volume backup", "scheduled task"} {
		n := runningOn(db, h, kind)
		out = append(out, check("no "+kind+" is running on the server", n == 0, fmt.Sprintf("%d %s(s) on this server are running. Wait until they finish, then transfer the server.", n, kind)))
	}
	return out
}

// Backups and tasks that run on the server would lose their owner. A run that started a day ago was left over by a
// stopped worker.
func runningOn(db *store.DB, h *store.Row, kind string) int {
	base := map[string]string{"database backup": "scheduled_database_backup", "volume backup": "scheduled_volume_backup", "scheduled task": "scheduled_task"}[kind]
	n := 0
	for _, run := range db.All(base+"_executions", "status='running' AND created_at>?", store.Now().Add(-24*time.Hour)) {
		plan := db.Find(base+"s", run.Get(base+"_id"))
		if plan == nil {
			continue
		}
		var r *store.Row
		switch kind {
		case "database backup":
			r = app.Morph(db, plan, "database")
		case "volume backup":
			if volume := app.Morph(db, plan, "backupable"); volume != nil {
				r = app.Morph(db, volume, "resource")
			}
		default:
			if r = db.Find("applications", plan.Get("application_id")); r == nil {
				r = db.Find("services", plan.Get("service_id"))
			}
		}
		if r == nil {
			continue
		}
		if owner := app.ServerOf(db, r); owner != nil && owner.ID() == h.ID() {
			n++
		}
	}
	return n
}

// systemSources lists the system-wide Git sources that the applications use. They stay on this instance.
func systemSources(db *store.DB, h *store.Row) map[string]map[string][]string {
	out := map[string]map[string][]string{"github": {}, "gitlab": {}}
	for _, r := range Resources(db, h, "applications") {
		kind := strings.TrimSuffix(app.TableOf(r.Str("source_type")), "_apps")
		if out[kind] == nil || r.Null("source_id") {
			continue
		}
		if src := db.One(kind+"_apps", "id=? AND is_system_wide=1", r.Int("source_id")); src != nil {
			out[kind][src.UUID()] = append(out[kind][src.UUID()], r.Str("name"))
		}
	}
	return out
}

func migrationNotes(db *store.DB, h *store.Row, missing map[string][]string) []string {
	var out []string
	here, projects := map[string]bool{}, map[int64]bool{}
	for _, table := range access.ResourceTables {
		for _, r := range Resources(db, h, table) {
			here[table+":"+r.UUID()] = true
			if env := db.Find("environments", r.Get("environment_id")); env != nil {
				projects[env.Int("project_id")] = true
			}
		}
	}
	for _, p := range db.All("projects", "team_id=? ORDER BY name", h.Int("team_id")) {
		if !projects[p.ID()] {
			continue
		}
		others := 0
		for _, table := range access.ResourceTables {
			for _, r := range db.All(table, "environment_id IN (SELECT id FROM environments WHERE project_id=?)", p.ID()) {
				if !here[table+":"+r.UUID()] {
					others++
				}
			}
		}
		if others > 0 {
			noun := "resources"
			if others == 1 {
				noun = "resource"
			}
			out = append(out, fmt.Sprintf("NOTE: project '%s' also has %d %s on other servers. They stay on this instance; only the resources of this server are transferred.", p.Str("name"), others, noun))
		}
	}
	for kind, sources := range systemSources(db, h) {
		for uuid, apps := range sources {
			if src := db.ByUUID(kind+"_apps", uuid); src != nil && slices.Contains(missing[kind], uuid) {
				label := map[string]string{"github": "GitHub App", "gitlab": "GitLab App"}[kind]
				out = append(out, fmt.Sprintf("NOTE: the system-wide %s '%s' of this instance is not transferred, and the target has no matching one. These applications need a new git source on the target: %s. The finish list on the target shows them.", label, src.Str("name"), strings.Join(apps, ", ")))
			}
		}
	}
	return out
}

func logLine(level, message string) payload {
	return payload{"at": store.Now().UTC().Format(time.RFC3339), "level": level, "message": message}
}

// The target chooses many of these texts, and every scheduler run reads the server rows. Keep the state small.
func limitState(m payload) payload {
	var cut func(v any, text, items int) any
	cut = func(v any, text, items int) any {
		switch v := v.(type) {
		case string:
			if r := []rune(v); len(r) > text {
				return string(r[:text]) + "..."
			}
		case []string:
			out := make([]any, len(v))
			for i := range v {
				out[i] = v[i]
			}
			return cut(out, text, items)
		case []any:
			v = v[max(0, len(v)-items):]
			out := make([]any, len(v))
			for i := range v {
				out[i] = cut(v[i], text, items)
			}
			return out
		case payload:
			out := payload{}
			for k := range v {
				out[k] = cut(v[k], text, items)
			}
			return out
		}
		return v
	}
	size := func(m payload) int { raw, _ := json.Marshal(m); return len(raw) }
	var out payload
	for _, limit := range [][2]int{{1000, 100}, {200, 50}, {50, 20}} {
		out = object(cut(m, limit[0], limit[1]))
		for size(out) > 65536 && len(list(out["log"])) > 1 {
			out["log"] = list(out["log"])[1:]
		}
		if size(out) <= 65536 {
			break
		}
	}
	return out
}

var errMigrationChanged = errors.New("Transfer changed before export.")

// editMigration changes the state of this transfer on the latest row. A newer transfer keeps its own state.
func editMigration(a *app.App, h *store.Row, started string, edit func(payload)) error {
	return a.DB.Tx(func(db *store.DB) error {
		current := db.Find("servers", h.ID())
		if current == nil || current.UUID() != h.UUID() {
			return errors.New("Server not found.")
		}
		meta := maps.Clone(current.Map("server_metadata"))
		m := maps.Clone(object(meta["migration"]))
		if m == nil || m["started_at"] != started {
			return errMigrationChanged
		}
		edit(m)
		meta["migration"] = limitState(m)
		db.Update(current, payload{"server_metadata": meta})
		db.AfterCommit(func() {
			a.Events.Send(app.Message{Team: h.Int("team_id"), Type: "server_transfer_updated", UUID: h.UUID()})
		})
		return nil
	})
}

func addLog(m payload, level, message string) {
	m["log"] = append(slices.Clone(list(m["log"])), logLine(level, message))
}

// transferToken accepts a token pasted with its header prefix.
func transferToken(raw string) string {
	token := strings.TrimSpace(raw)
	if len(token) >= 7 && strings.EqualFold(token[:7], "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	return token
}

// Resolve at connection time and dial the checked address. Never forward a transfer token on a redirect.
// An error means that no answer arrived; the body of an answer that is not JSON is empty.
func transferRequest(ctx context.Context, a *app.App, wait time.Duration, endpoint, token string, data any) (int, payload, error) {
	method := "GET"
	var body io.Reader
	if data != nil {
		method = "POST"
		raw, e := json.Marshal(data)
		if e != nil {
			return 0, nil, e
		}
		body = bytes.NewReader(raw)
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, method, endpoint, body)
	if e != nil || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Hostname() == "" || strings.ContainsAny(token, "\r\n") {
		return 0, nil, errors.New("invalid transfer target")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	client := *a.HTTP
	client.Timeout = wait
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if client.Transport == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		defer tr.CloseIdleConnections()
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, e := net.SplitHostPort(addr)
			if e != nil {
				return nil, e
			}
			ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if e != nil {
				return nil, e
			}
			for _, ip := range ips {
				ip = ip.Unmap()
				if !ip.IsGlobalUnicast() || ip.IsPrivate() || !ip.Is4() {
					continue
				}
				return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			return nil, errors.New("the target must have a public IPv4 address")
		}
		client.Transport = tr
	}
	response, e := app.Do(&client, req)
	if e != nil {
		var cause *url.Error
		if errors.As(e, &cause) {
			e = cause.Err
		}
		return 0, nil, e
	}
	defer response.Body.Close()
	result := payload{}
	json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&result)
	return response.StatusCode, result, nil
}

func targetMessage(body payload) string {
	if message := store.String(body["message"]); message != "" {
		return message
	}
	return "no details"
}

// targetChecks asks the target whether it accepts the token and can import this server, so a wrong token or a conflict
// is found before anything is sent.
func targetChecks(ctx context.Context, a *app.App, h *store.Row, target, token string) ([]gate, map[string][]string) {
	q := url.Values{"ip": {h.Str("ip")}, "port": {h.Str("port")}, "server_uuid": {h.UUID()}, "schema_version": {"1"}}
	for kind, sources := range systemSources(a.DB, h) {
		for uuid := range sources {
			q.Add("system_"+kind+"_apps[]", uuid)
		}
	}
	reach := "the target instance at " + target + " can be reached"
	unchecked := func(label string) gate {
		return gate{label: "the checks on the target instance", skipped: true, message: "They did not run, because \"" + label + "\" failed."}
	}
	status, body, err := transferRequest(ctx, a, 15*time.Second, target+"/api/v1/servers/import/check?"+q.Encode(), token, nil)
	if err != nil {
		return []gate{check(reach, false, "This instance cannot reach the target instance: "+err.Error()+"."), unchecked(reach)}, nil
	}
	out := []gate{check(reach, true, "")}
	for _, c := range []struct {
		status         int
		label, message string
	}{
		// An unknown route answers before the token is read, so this comes first.
		{404, "the target instance supports server transfer", "The target instance does not support server transfer. Upgrade it to version " + app.Version + " or newer."},
		{401, "the target instance accepts the API token", "The target instance does not accept the API token. Create a new token on the target instance and paste it here."},
		{403, "the API token can create servers on the target instance", "Use a token with the root permission, or the write and deploy permissions, from an admin or owner. Target response: " + targetMessage(body)},
	} {
		if status == c.status {
			return append(out, check(c.label, false, c.message), unchecked(c.label)), nil
		}
		out = append(out, check(c.label, true, ""))
	}
	answers := list(body["checks"])
	if status != 200 && status != 422 || len(answers) == 0 {
		return append(out, check("the target instance answered the checks", false, fmt.Sprintf("The target instance answered with HTTP %d: %s", status, targetMessage(body)))), nil
	}
	for _, raw := range answers {
		c := object(raw)
		label := store.String(c["label"])
		if label == "" {
			label = "unknown check"
		}
		out = append(out, check("on the target: "+label, c["ok"] == true, store.String(c["message"])))
	}
	missing := map[string][]string{}
	for kind, ids := range object(body["missing_system_sources"]) {
		for _, id := range list(ids) {
			missing[kind] = append(missing[kind], store.String(id))
		}
	}
	return out, missing
}

func migrationRuns(h *store.Row) bool {
	m := object(h.Map("server_metadata")["migration"])
	return m["status"] == "running" && store.ParseTime(store.String(m["started_at"])).After(store.Now().Add(-staleMigration))
}

// StartMigration runs every check now, so the user sees all problems at once, and then queues the transfer.
func StartMigration(ctx context.Context, a *app.App, h *store.Row, target, token string) (map[string]any, error) {
	target = strings.TrimRight(strings.TrimSpace(target), "/")
	token = transferToken(token)
	if token == "" {
		return nil, errors.New("A target instance API token is required (root or write + deploy).")
	}
	if migrationRuns(h) {
		return nil, errors.New("A transfer of this server is already running.")
	}
	now := store.Now().UTC().Format(time.RFC3339Nano)
	log := []any{logLine("info", "Running checks before the transfer to "+target+".")}
	checks := migrationChecks(a.DB, h)
	uptime, err := remote.RunRaw(ctx, a.Remote, h, "uptime")
	reason := "no answer"
	if err != nil {
		reason = strings.TrimRight(err.Error(), ". ")
	}
	checks = append(checks, check("this instance can connect to the server over SSH", err == nil && uptime != "", "This instance cannot connect to the server over SSH: "+reason+". Fix the connection, then transfer again."))
	more, missing := targetChecks(ctx, a, h, target, token)
	checks = append(checks, more...)
	var failed []string
	for _, c := range checks {
		switch {
		case c.skipped:
			log = append(log, logLine("warning", "NOT CHECKED: "+c.label+". "+c.message))
		case c.ok:
			log = append(log, logLine("success", "OK: "+c.label+"."))
		default:
			failed = append(failed, c.message)
			log = append(log, logLine("error", "FAILED: "+c.label+". "+c.message))
		}
	}
	for _, note := range migrationNotes(a.DB, h, missing) {
		log = append(log, logLine("info", note))
	}
	migration := payload{"status": "running", "target_url": target, "started_at": now}
	var problem error
	if len(failed) > 0 {
		problem = fmt.Errorf("%d of %d checks failed: %s", len(failed), len(checks), strings.Join(failed, " "))
		log = append(log, logLine("error", fmt.Sprintf("The transfer did not start, because %d check(s) failed. Fix them, then transfer again.", len(failed))))
		migration["status"], migration["phase"] = "failed", "checks"
		migration["finished_at"], migration["error"] = store.Now().UTC().Format(time.RFC3339), problem.Error()
	} else {
		log = append(log, logLine("info", "All checks passed. The transfer is queued."))
	}
	migration["log"] = log
	migration = limitState(migration)
	err = a.DB.Tx(func(db *store.DB) error {
		current := db.Find("servers", h.ID())
		if current == nil || current.UUID() != h.UUID() {
			return errors.New("Server not found.")
		}
		if migrationRuns(current) {
			return errors.New("A transfer of this server is already running.")
		}
		meta := maps.Clone(current.Map("server_metadata"))
		if meta == nil {
			meta = payload{}
		}
		meta["migration"] = migration
		db.Update(current, payload{"server_metadata": meta})
		if problem == nil {
			a.Jobs.Enqueue(db, time.Now(), "", "migrate_server_to_instance", payload{"server": h.ID(), "target_url": target, "target_token": db.Crypt().Encrypt(token), "started_at": now})
		}
		return nil
	})
	if err == nil {
		err = problem
	}
	return migration, err
}

const maxProjectIcon = 2 << 20

// exportHost makes the bundle. Everything in it is a secret.
func exportHost(a *app.App, h *store.Row) (payload, error) {
	db := a.DB
	key := db.One("private_keys", "id=? AND team_id=?", h.Int("private_key_id"), h.Int("team_id"))
	if key == nil {
		return nil, errors.New("Private key not found.")
	}
	st, settings := app.SettingsOf(db, h), payload{}
	for _, c := range st.T.Cols {
		if movesSetting(c.Name) {
			settings[c.Name] = st.Get(c.Name)
		}
	}
	host := selected(h, "uuid name description ip port user proxy proxy_error_page swarm_cluster")
	host["settings"], host["server_role"], host["is_build_server"] = settings, st.Str("server_role"), app.BuildOnly(st)
	destinations := []any{}
	for _, kind := range []string{"standalone", "swarm"} {
		for _, d := range db.All(kind+"_dockers", "server_id=?", h.ID()) {
			item := selected(d, "uuid name network")
			item["type"] = kind
			destinations = append(destinations, item)
		}
	}
	b := payload{"schema_version": 1, "coolify_version": app.Version, "export_id": store.NewID(), "exported_at": store.Now().UTC().Format(time.RFC3339),
		"source_instance": payload{"url": instanceAddress(a), "name": "Lighter"}, "warnings": []any{}, "post_transfer_checklist": []any{},
		"server": host, "private_key": selected(key, "uuid name description private_key is_git_related fingerprint"), "destinations": destinations, "projects": []any{}}
	if err := exportWorkloads(db, h, b); err != nil {
		return nil, err
	}
	each("", b["projects"], func(_ string, m payload) {
		p := db.ByUUID("projects", m["uuid"])
		if p == nil || p.Blank("icon_path") || a.ProjectIcon == nil {
			return
		}
		data, err := a.ProjectIcon(p)
		why := ""
		if err != nil || len(data) == 0 {
			why = "cannot be read"
		} else if len(data) > maxProjectIcon {
			why = "is larger than 2 MB"
		}
		if why != "" {
			b["warnings"] = append(list(b["warnings"]), "The icon of project "+p.Str("name")+" "+why+", so it is not transferred. Upload it again on the target instance.")
			return
		}
		m["icon"] = payload{"content_base64": base64.StdEncoding.EncodeToString(data), "extension": "jpg", "mime": http.DetectContentType(data)}
	})
	return b, nil
}

// targetState asks the target what it knows about this export: claimed, imported, absent, rejected, or unknown.
func targetState(ctx context.Context, a *app.App, h *store.Row, target, token, export string) string {
	status, body, err := transferRequest(ctx, a, 15*time.Second, target+"/api/v1/servers/"+h.UUID()+"/transfer", token, nil)
	state := object(body["transfer"])
	switch {
	case err != nil:
		return "unknown"
	case status == 401 || status == 403:
		return "rejected"
	case status == 404:
		return "absent"
	case status/100 != 2:
		return "unknown"
	case state["export_id"] != export:
		return "absent"
	case state["status"] == "claimed" || state["status"] == "imported":
		return store.String(state["status"])
	}
	return "unknown"
}

type migration struct {
	app                    *app.App
	host                   *store.Row
	target, token, started string
}

func (m migration) log(level, message string) {
	editMigration(m.app, m.host, m.started, func(state payload) { addLog(state, level, message) })
}

func (m migration) finish(status string, details payload) {
	editMigration(m.app, m.host, m.started, func(state payload) {
		maps.Copy(state, details)
		state["status"], state["finished_at"] = status, store.Now().UTC().Format(time.RFC3339)
		switch status {
		case "succeeded":
			delete(state, "error")
			addLog(state, "success", "Transfer finished. The target instance manages the server now.")
		case "unknown":
			addLog(state, "warning", "Transfer result unknown: "+store.String(state["error"]))
		default:
			addLog(state, "error", "Transfer failed: "+store.String(state["error"]))
		}
	})
}

// send posts the bundle. A request that breaks or times out does not mean that the import failed: the target can still
// finish it, so its state decides.
func (m migration) send(ctx context.Context, b payload) (payload, error) {
	address := m.target + "/api/v1/servers/import"
	status, body, err := transferRequest(ctx, m.app, importTimeout, address, m.token, payload{"bundle": b, "dry_run": false, "adopt_mode": true, "preserve_uuids": true})
	switch {
	case err == nil && status/100 == 2:
		if len(body) == 0 {
			return nil, errors.New("Invalid response from the target instance.")
		}
		return body, nil
	case err == nil && status == 404:
		return nil, errors.New("The target instance does not support server transfer. Upgrade it to version " + app.Version + " or newer.")
	case err == nil && status < 500:
		return nil, fmt.Errorf("Target import failed (HTTP %d): %s", status, targetMessage(body))
	}
	reason := "the request could not reach the target or timed out"
	if err == nil {
		reason = fmt.Sprintf("the target answered with HTTP %d", status)
	}
	m.log("warning", "The import request did not finish ("+reason+"). The target can still finish the import, so this instance asks the target for the result.")
probe:
	for attempt := range probeAttempts {
		select {
		case <-time.After(probeInterval):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		m.log("info", fmt.Sprintf("Asking the target for the import result (attempt %d of %d).", attempt+1, probeAttempts))
		switch state := targetState(ctx, m.app, m.host, m.target, m.token, store.String(b["export_id"])); state {
		case "rejected":
			break probe
		case "claimed", "imported":
			return payload{"server_uuid": m.host.UUID(), "export_id": b["export_id"], "claimed": state == "claimed", "warnings": []any{"The import request to the target timed out. The target status confirms the import."}}, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("Could not reach target instance at %s: %w", address, err)
	}
	return nil, fmt.Errorf("Target import failed (HTTP %d): %s", status, targetMessage(body))
}

func migrateHost(a *app.App, j app.Job, h *store.Row) error {
	m := migration{a, h, j.Str("target_url"), "", j.Str("started_at")}
	state := object(h.Map("server_metadata")["migration"])
	if state["status"] != "running" || state["target_url"] != m.target || state["started_at"] != m.started {
		return nil
	}
	token, err := a.DB.Crypt().Decrypt(j.Str("target_token"))
	if err != nil {
		m.finish("failed", payload{"error": "The migration token is unavailable."})
		return nil
	}
	m.token = token
	// The export was sent before the process stopped. Sending it again could import the server twice.
	if store.String(state["export_id"]) != "" {
		m.recover(j.Context, "The transfer stopped before it finished.")
		return nil
	}
	err = m.run(j.Context)
	switch {
	case err == nil:
	case errors.Is(j.Context.Err(), context.Canceled):
		return err // Shutdown: the next start asks the target.
	case j.Context.Err() != nil:
		m.recover(context.WithoutCancel(j.Context), "The transfer did not finish in time.")
	default:
		m.finish("failed", payload{"error": err.Error()})
	}
	return nil
}

// recover asks the target once for the result of a transfer that was stopped.
func (m migration) recover(ctx context.Context, reason string) {
	current := m.app.DB.Find("servers", m.host.ID())
	if current == nil {
		return
	}
	export := store.String(object(current.Map("server_metadata")["migration"])["export_id"])
	if export == "" {
		m.finish("failed", payload{"error": reason})
		return
	}
	switch targetState(ctx, m.app, m.host, m.target, m.token, export) {
	case "claimed":
		MarkTransferred(m.app, current, m.target, export, false)
		m.finish("succeeded", payload{"warnings": []any{"The transfer job stopped before it finished. The target status confirms that the target manages the server."}})
	case "imported", "absent":
		m.finish("failed", payload{"error": reason})
	default:
		m.finish("unknown", payload{"error": reason + " This instance could not ask " + m.target + " whether it imported the server. Check the server on the target. If the target manages it, call POST /api/v1/servers/" + m.host.UUID() + "/transfer/complete on this instance. If not, transfer again."})
	}
}

func (m migration) run(ctx context.Context) error {
	a, h := m.app, m.host
	for _, c := range migrationChecks(a.DB, h) {
		if !c.ok {
			return errors.New(c.message)
		}
	}
	m.log("info", "Exporting the server configuration and its resources.")
	b, err := exportHost(a, h)
	if err != nil {
		return err
	}
	export := store.String(b["export_id"])
	if err := editMigration(a, h, m.started, func(state payload) {
		state["export_id"] = export
		addLog(state, "info", "Export "+export+" created. Sending it to "+m.target+". The target imports the server and takes over management.")
	}); err != nil {
		return err
	}
	result, err := m.send(ctx, b)
	if err != nil {
		return err
	}
	warnings, checklist := list(b["warnings"]), []any{}
	for _, warning := range list(result["warnings"]) {
		if text, ok := warning.(string); ok && !slices.Contains(warnings, warning) {
			warnings = append(warnings, text)
		}
	}
	// The target knows its own public address, so its steps win.
	for _, source := range []any{result["checklist"], b["post_transfer_checklist"]} {
		for _, step := range list(source) {
			if text, ok := step.(string); ok {
				checklist = append(checklist, strings.ReplaceAll(text, "{target_url}", m.target))
			}
		}
		if len(checklist) > 0 {
			break
		}
	}
	if result["claimed"] != true || result["server_uuid"] != h.UUID() || result["export_id"] != export {
		var reasons []string
		for _, warning := range list(result["warnings"]) {
			reasons = append(reasons, store.String(warning))
		}
		if len(reasons) == 0 {
			reasons = []string{"none"}
		}
		return errors.New("Server was imported on " + m.target + ", but the target could not take management of it. This instance still manages the server. Delete the imported server on the target, fix the problem, then transfer again. Target warnings: " + strings.Join(reasons, " "))
	}
	m.log("success", "The target imported the server and manages it now. Disabling management on this instance.")
	current := a.DB.Find("servers", h.ID())
	if current == nil || current.UUID() != h.UUID() {
		return errors.New("Server not found.")
	}
	MarkTransferred(a, current, m.target, export, false)
	details := payload{"warnings": warnings, "checklist": checklist}
	if address := store.String(result["server_url"]); Linkable(address) {
		details["target_server_url"] = address
	}
	m.finish("succeeded", details)
	return nil
}

// Linkable tells whether an address sent by another instance may be shown as a link.
func Linkable(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

// TargetError checks the address of another instance that receives credentials.
func TargetError(address string) string {
	u, e := url.Parse(address)
	if e != nil || u.Hostname() == "" || u.Scheme == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "A valid target instance URL is required (e.g. https://coolify.example.com)."
	}
	if u.Scheme != "https" {
		return "The target instance URL must use https, because the transfer sends credentials."
	}
	ip := net.ParseIP(u.Hostname())
	if strings.EqualFold(u.Hostname(), "localhost") || ip != nil && (!ip.IsGlobalUnicast() || ip.IsPrivate()) {
		return "The target URL must be a public address."
	}
	return ""
}

func TransferBackToken(uuid string) string { return "transfer back " + uuid }

// TransferBack asks the instance that manages the server now to transfer it back. That instance runs a normal transfer
// with the token of this instance, and the import here replaces the archive.
func TransferBack(ctx context.Context, a *app.App, h *store.Row, manager, managerToken, here, hereToken string) error {
	if !Transferred(h) {
		return errors.New("Only a server that was transferred to another instance can be transferred back.")
	}
	manager = strings.TrimRight(strings.TrimSpace(manager), "/")
	if why := TargetError(manager); why != "" {
		return errors.New(why)
	}
	managerToken = transferToken(managerToken)
	if managerToken == "" {
		return errors.New("A token of the other instance is required.")
	}
	here = strings.TrimRight(strings.TrimSpace(here), "/")
	if u, err := url.Parse(here); err != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("Enter the URL at which the other instance reaches this instance.")
	}
	status, body, err := transferRequest(ctx, a, time.Minute, manager+"/api/v1/servers/"+h.UUID()+"/migrate", managerToken, payload{"target_url": here, "target_token": hereToken})
	if err != nil {
		return fmt.Errorf("This instance cannot reach %s: %w", manager, err)
	}
	message := targetMessage(body)
	switch status {
	case 202:
	case 401:
		return errors.New("The other instance does not accept the API token.")
	case 403:
		return errors.New("The API token of the other instance needs root, or read:sensitive and write, from an admin or owner. " + message)
	case 404:
		return errors.New("The other instance does not know this server, or does not support transfers. " + message)
	default:
		return fmt.Errorf("The other instance did not start the transfer back (HTTP %d): %s", status, message)
	}
	return a.DB.Tx(func(db *store.DB) error {
		current := db.Find("servers", h.ID())
		if current == nil || !Transferred(current) {
			return nil // The import already replaced the archive.
		}
		meta := maps.Clone(current.Map("server_metadata"))
		state := maps.Clone(object(meta["transfer"]))
		state["transfer_back"] = payload{"requested_at": store.Now().UTC().Format(time.RFC3339), "from": manager}
		meta["transfer"] = state
		db.Update(current, payload{"server_metadata": meta})
		return nil
	})
}
