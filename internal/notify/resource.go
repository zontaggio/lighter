package notify

import (
	"errors"
	"fmt"
	"html"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/store"
)

func resourceURL(d *store.DB, base string, r *store.Row) string {
	if r == nil {
		return ""
	}
	if r.Has("service_id") && !r.Null("service_id") {
		r = d.Find("services", r.Int("service_id"))
	}
	if r == nil || !r.Has("environment_id") {
		return ""
	}
	e := d.Find("environments", r.Int("environment_id"))
	if e == nil {
		return ""
	}
	p := d.Find("projects", e.Int("project_id"))
	if p == nil {
		return ""
	}
	kind := app.Snake(r.T.Name)
	if strings.HasPrefix(kind, "standalone_") {
		kind = "database"
	}
	return base + "/project/" + p.UUID() + "/environment/" + e.UUID() + "/" + kind + "/" + r.UUID()
}

func (n *notice) field(name, value string, inline bool) {
	n.fields = append(n.fields, data{"name": name, "value": value, "inline": inline})
}
func (n *notice) button(label, url string) {
	if url != "" {
		n.buttons = append(n.buttons, data{"text": label, "url": url})
	}
}

func (n *notice) task(t *store.Row, j app.Job, success bool) {
	name, output, url := t.Str("name"), j.Str("output"), store.String(n.webhook["url"])
	n.ability = "update"
	title := "Scheduled task (" + name + ") succeeded."
	subject := title
	detail := "Scheduled task (" + name + ") completed successfully."
	full := "Scheduled task (" + name + ") completed successfully with the following output:\n\n" + output
	n.discordTitle = ":white_check_mark: " + n.title
	n.discord = title
	n.push = "Coolify: " + title
	n.telegram = n.push
	n.slack = title
	if !success {
		title = "Scheduled task (" + name + ") failed."
		summary := ""
		if j.Bool("disabled") {
			title = "Scheduled task (" + name + ") was disabled because it keeps failing."
			n.title = "Scheduled task disabled"
			summary = t.Str("disabled_reason")
			if summary == "" {
				summary = "Disabled automatically."
			}
			summary += " Fix the task, then enable it again."
		} else {
			if count := t.Int("consecutive_failures"); count > 1 && !t.Null("failing_since") {
				summary = fmt.Sprintf("It failed %d times in a row since %s UTC. ", count, t.Time("failing_since").UTC().Format(time.DateTime))
			}
			summary += "While it keeps failing, you get at most one notification each day. After 10 failures in a row over more than 24 hours, Coolify disables the task."
		}
		subject = "[ACTION REQUIRED] " + title
		detail = title + "\n\n" + summary
		full = detail + "\n\nLast error:\n\n" + output
		n.discordTitle = ":cross_mark: " + n.title
		n.discord = detail
		n.slack = detail
		n.telegram = "Coolify: " + detail + "\n\nOutput: " + output
		n.push = html.EscapeString(title) + "<br/>" + html.EscapeString(summary) + "<br/>"
		if output != "" {
			n.push += "<br/><b>Error Output:</b>" + html.EscapeString(output)
			n.slack += "\n\n*Error Output:* " + output
		}
	}
	n.pushTitle = n.title
	if url != "" {
		n.field("Scheduled task", "[Link]("+url+")", false)
		n.button("Open task in Coolify", url)
		n.slack += "\n\n*Task URL:* " + url
		link := "\n\nClick [here](" + url + ") to view the task."
		detail += link
		full += link
	}
	n.withoutOutput = email("Coolify: "+subject, detail)
	n.mail = email("Coolify: "+subject, full)
}

func blockedTitle(raw any) string {
	text := []rune(strings.Join(strings.Fields(store.String(raw)), " "))
	headline := strings.TrimRight(string(text[:min(len(text), 300)]), ".")
	if headline == "" {
		return "Deploy blocked by the image scan"
	}
	if !strings.HasPrefix(headline, "Deploy blocked") {
		return "Deploy blocked: " + headline
	}
	return headline
}

func (n *notice) deployment(name string, success bool, gate data) {
	w := n.webhook
	url, domain := store.String(w["deployment_url"]), store.String(w["fqdn"])
	pr := store.String(w["pull_request_id"])
	label := "Application"
	if pr != "" {
		domain = store.String(w["preview_fqdn"])
		label = "Preview"
		n.discord = "Pull request: " + pr
	} else if domain != "" {
		n.discord = "[Open application](" + domain + ")"
	}
	subject := "New version is deployed of " + name
	logs := "Deployment logs"
	if success {
		n.discordTitle = ":white_check_mark: " + n.title
		n.slack = "New version successfully deployed for " + name
		n.push = n.title + " of " + name
		n.telegram = "✅ " + n.push
		if pr != "" {
			n.discordTitle = ":white_check_mark: Preview deployment successful"
			n.title = "Pull request #" + pr + " successfully deployed"
			subject = "Pull request #" + pr + " of " + name + " deployed successfully"
			n.push = "New PR" + pr + " version successfully deployed of " + name
			n.telegram = "Coolify: " + n.push
			if domain != "" {
				n.field("Application", "[Link]("+domain+")", false)
			}
		}
		n.button("Open Application", domain)
	} else {
		n.critical = true
		logs = "Deployment Logs"
		n.discordTitle = ":cross_mark: Deployment failed"
		subject = "Deployment failed of " + name + "."
		n.telegram = "Coolify: Deployment failed of " + name + " (" + domain + "): "
		n.push = "Deployment failed for " + name
		if pr != "" {
			n.title = "Pull request #" + pr + " deployment failed"
			subject = "Deployment failed of pull request #" + pr + " of " + name + "."
			n.telegram = "Coolify: Pull request #" + pr + " of " + name + " (" + domain + ") deployment failed: "
			n.push = "Pull request deployment failed for " + name
		}
		n.slack = n.push
	}
	if !success && gate["blocked"] == true {
		subject = blockedTitle(gate["headline"]) + " (" + name + ")."
		plain := gate["headline_plain"]
		if plain == nil && !strings.ContainsAny(store.String(gate["headline"]), "0123456789") {
			plain = gate["headline"]
		}
		n.title = blockedTitle(plain)
		n.discordTitle = n.title
		n.telegram = "Coolify: " + n.title + " (" + name + "): "
		n.push = "The image scan blocked the deployment of " + name + "."
		n.slack = n.push
		domain = ""
		w["blocked"] = true
		w["message"] = n.title
	}
	n.pushTitle = n.title
	n.push = html.EscapeString(n.push)
	if domain != "" {
		n.slack += "\n" + label + " URL: " + domain
	}
	project, environment := store.String(w["project"]), store.String(w["environment"])
	n.field("Project", project, true)
	n.field("Environment", environment, true)
	n.field("Name", name, true)
	n.field(logs, "[Link]("+url+")", false)
	if pr != "" && !success && w["fqdn"] != nil {
		n.field("Domain", store.String(w["fqdn"]), true)
	}
	n.button("Deployment logs", url)
	n.slack += "\n\n*Project:* " + project + "\n*Environment:* " + environment + "\n*<" + url + "|Deployment Logs>*"
	n.mail = email("Coolify: "+subject, subject+"\n\nDeployment logs: "+url)
}

func (n *notice) backup(a *app.App, j app.Job, base string) error {
	w := n.webhook
	event := j.Str("event")
	volume := strings.HasPrefix(event, "volume_") || event == "recovery_failed"
	table, relation := "scheduled_database_backup", "database"
	if volume {
		table, relation = "scheduled_volume_backup", "backupable"
	}
	id, execution := j.Int("backup_id"), j.Int("execution_id")
	if execution == 0 {
		execution = j.Int("backup_execution")
	}
	var x, b, r *store.Row
	if execution > 0 {
		x = a.DB.Find(table+"_executions", execution)
		if x == nil || id != 0 && id != x.Int(table+"_id") {
			return errors.New("unknown backup execution")
		}
		id = x.Int(table + "_id")
	}
	name, dbName, frequency, output := j.Str("database_name"), j.Str("database_type"), j.Str("frequency"), j.Str("output")
	url := j.Str("url")
	storage := "Unknown storage"
	if id != 0 {
		b = a.DB.One(table+"s", "team_id = ? AND id = ?", j.Int("team"), id)
		if b == nil {
			return errors.New("unknown backup")
		}
		frequency = b.Str("frequency")
		r = app.Morph(a.DB, b, relation)
		if volume && r != nil {
			if r.T.Name == "local_file_volumes" {
				storage = "Directory " + r.Str("fs_path")
			} else {
				storage = "Volume " + r.Str("name")
			}
			r = app.Morph(a.DB, r, "resource")
		}
		if r != nil {
			if team, found := a.TeamOf(a.DB, r); !found || team != j.Int("team") {
				return errors.New("unknown backup owner")
			}
			n.resource = r
			name = r.Str("name")
			url = resourceURL(a.DB, base, r)
		}
		if x != nil {
			if !volume && !x.Blank("database_name") {
				dbName = x.Str("database_name")
			}
			if output == "" {
				output = x.Str("message")
			}
		}
	}
	if url == "" {
		url = base
	}
	w["url"] = url
	trigger := j.Str("trigger")
	if trigger == "" {
		trigger = "scheduled"
	}
	label := map[string]string{"scheduled": "Scheduled", "manual": "Manual", "before_update": "Before Coolify update"}[trigger]
	if volume {
		w["resource_name"] = name
		w["storage"] = storage
		n.button("Open resource in Coolify", url)
	} else {
		w["database_name"] = name
		if event != "backup_missing" {
			w["database_type"] = dbName
			w["database_uuid"] = j.Str("database_uuid")
			if r != nil {
				w["database_uuid"] = r.UUID()
			}
			w["trigger"] = trigger
		} else {
			delete(w, "url")
		}
	}
	subject, summary := n.title, n.title
	switch event {
	case "backup_missing", "volume_backup_missing":
		if b == nil {
			return errors.New("missing backup schedule")
		}
		w["days"] = b.Int("missing_backup_notification_days")
		w["backup_uuid"] = b.UUID()
		w["last_execution_at"] = nil
		if last := a.DB.One(table+"_executions", table+"_id = ? ORDER BY created_at DESC", b.ID()); last != nil {
			w["last_execution_at"] = last.Time("created_at").Format(time.DateTime)
		}
		summary = fmt.Sprintf("The enabled backup schedule for %s has produced no executions in the last %d day(s).", name, w["days"])
	case "recovery_failed":
		if x == nil {
			return errors.New("missing recovery execution")
		}
		w["event"] = "volume_backup_recovery_failed"
		w["execution_uuid"] = x.UUID()
		w["reason"] = x.Get("recovery_error")
		w["containers_stopped"] = x.Bool("stop_recovery_pending")
		summary += " for " + name
	default:
		w["frequency"] = frequency
		prefix := "Database backup for " + name + " (db:" + dbName + ")"
		if volume {
			prefix = "Storage backup of " + storage + " (" + name + ")"
		}
		summary = prefix + " was successful."
		subject = "Backup successfully done for " + name
		n.field("Frequency", frequency, true)
		if !volume {
			n.field("Trigger", label, true)
		}
		if strings.HasSuffix(event, "_failed") {
			n.critical = true
			summary = prefix + " has FAILED."
			subject = "[ACTION REQUIRED] Database Backup FAILED for " + name
			if volume {
				subject = "[ACTION REQUIRED] Storage backup FAILED for " + name
			}
			w["error_output"] = output
			n.field("Output", output, false)
		} else if event == "volume_backup_success" {
			w["warning"] = nil
			w["upload_failed"] = j.Bool("upload_failed")
			if output != "" {
				w["warning"] = output
				n.title = "Storage backup succeeded with a warning"
				n.level = "warning"
				summary += " Warning: " + output
			}
			if j.Bool("upload_failed") {
				n.title = "Storage backup upload failed"
				n.level = "error"
				summary = prefix + " was created on the server, but the upload to the backup storage failed. The local archive is kept. " + output
			}
			w["message"] = n.title
		} else if event == "backup_success_with_s3_warning" {
			n.level = "warning"
			w["success"] = true
			w["s3_error"] = output
			summary = prefix + " succeeded locally but failed to upload to the backup storage."
		}
		n.slack = summary + "\n\n*Frequency:* " + frequency
		n.telegram = "Coolify: " + strings.Replace(strings.Replace(summary, " has FAILED.", " was FAILED.", 1), " was ", " with frequency of "+frequency+" was ", 1)
		n.push = html.EscapeString(strings.Replace(summary, " has FAILED.", " was FAILED", 1)) + "<br/><br/><b>Frequency:</b> " + html.EscapeString(frequency) + "."
		if !volume {
			n.slack += "\n\n*Trigger:* " + label
			n.telegram += "\nTrigger: " + label
			n.push += "<br/><b>Trigger:</b> " + label
		}
		if n.critical {
			n.slack += "\n\n*Error Output:* " + output
			n.telegram += "\n\nReason:\n" + output
			n.push += "<br/><b>Reason:</b> " + html.EscapeString(output)
		}
		if volume {
			n.slack += "\n\n<" + url + "|Open resource in Coolify>"
		}
	}
	n.discord = summary
	n.discordTitle = map[string]string{"success": ":white_check_mark: ", "error": ":cross_mark: ", "warning": ":warning: "}[n.level] + n.title
	n.pushTitle = n.title
	if n.slack == "" {
		n.slack = summary
		n.telegram = "Coolify: " + summary
		n.push = html.EscapeString(summary)
	}
	text := summary
	if frequency != "" {
		text += "\n\nFrequency: " + frequency
	}
	if !volume && w["trigger"] != nil {
		text += "\n\nTrigger: " + label
	}
	if output != "" {
		n.ability = "viewSensitive"
		n.withoutOutput = email("Coolify: "+subject, strings.ReplaceAll(text, output, ""))
		if !strings.Contains(text, output) {
			text += "\n\nReason:\n\n" + output
		}
	}
	n.mail = email("Coolify: "+subject, text)
	return nil
}

func (n notice) security(a *app.App, j app.Job, base string) (notice, error) {
	url := base + "/vulnerabilities"
	text := ""
	resolve := func(v data) *store.Row {
		table := app.TableOf(store.String(v["resource_type"]))
		if table == "" {
			return nil
		}
		r := a.DB.Find(table, v["resource_id"])
		if team, ok := a.TeamOf(a.DB, r); !ok || team != j.Int("team") {
			return nil
		}
		return r
	}
	if j.Str("event") == "vulnerability_digest" {
		n.title = "Daily security digest"
		n.level = "warning"
		items := []data{}
		rows, _ := j.Args["resources"].([]any)
		for _, raw := range rows {
			v, _ := raw.(data)
			r := resolve(v)
			if r == nil {
				continue
			}
			link := resourceURL(a.DB, base, r) + "/vulnerabilities"
			items = append(items, data{"name": r.Str("name"), "uuid": r.UUID(), "url": link, "status": v["status"], "action": v["action"]})
			text += r.Str("name") + ": Security update\n"
		}
		if len(items) == 0 {
			return n, errors.New("unknown digest resources")
		}
		n.webhook = data{"success": false, "message": n.title, "event": "image_vulnerabilities_digest", "url": url, "resources": items, "ignores_ending": false, "servers_failing": []any{}}
	} else {
		r := resolve(j.Args)
		if r == nil {
			return n, errors.New("unknown image owner")
		}
		n.resource = r
		n.critical = true
		url = resourceURL(a.DB, base, r) + "/vulnerabilities"
		problem := "problems"
		if j.Int("count") == 1 {
			problem = "a problem"
		}
		use := "are likely to use"
		if j.Bool("exploited") {
			use = "are using"
		}
		text = r.Str("name") + ": " + problem + " that attackers " + use
		n.title = "No fix yet"
		status := "no_fix"
		var action any
		if j.Bool("fixable") {
			n.title = "Update now"
			status = "update_now"
			action = "Update the affected packages."
			text += ". " + store.String(action)
		} else {
			text += ", and no fixed version exists yet."
		}
		n.webhook = data{"success": false, "message": n.title, "event": "image_exploited_problem", "resource_name": r.Str("name"), "resource_uuid": r.UUID(), "url": url, "status": status, "text": text, "action": action}
	}
	n.button("Open security status", url)
	n.discordTitle = n.title
	n.pushTitle = n.title
	n.slack = text
	n.discord = text
	n.telegram = text
	n.push = html.EscapeString(text)
	n.mail = email("Coolify: "+n.title, text+"\n\n"+url)
	return n, nil
}

func (n notice) restart(a *app.App, j app.Job, base string) (notice, error) {
	var r *store.Row
	for _, key := range []string{"application", "preview", "service_application", "service_database"} {
		if j.Args[key] == nil {
			continue
		}
		table := key + "s"
		if key == "preview" {
			table = "application_previews"
		}
		r = a.DB.Find(table, j.Int(key))
		break
	}
	if team, ok := a.TeamOf(a.DB, r); !ok || team != j.Int("team") {
		return n, errors.New("unknown restart owner")
	}
	owner := r
	name := ""
	count, maxCount := j.Int("restart_count"), j.Int("max_restart_count")
	if r.Has("restart_count") {
		count = r.Int("restart_count")
		maxCount = r.Int("max_restart_count")
	}
	if r.T.Name == "application_previews" {
		owner = a.DB.Find("applications", r.Int("application_id"))
		if owner == nil {
			return n, errors.New("unknown preview application")
		}
		name = owner.Str("name") + " PR #" + r.Str("pull_request_id")
		maxCount = owner.Int("max_restart_count")
	} else {
		name = r.Str("name")
		if r.Has("service_id") {
			owner = a.DB.Find("services", r.Int("service_id"))
		}
	}
	if owner == nil {
		return n, errors.New("unknown restart resource")
	}
	e := a.DB.Find("environments", owner.Int("environment_id"))
	p := a.DB.Find("projects", e.Int("project_id"))
	url := resourceURL(a.DB, base, owner)
	var fqdn any
	if r.Has("fqdn") && !r.Null("fqdn") {
		fqdn, _, _ = strings.Cut(r.Str("fqdn"), ",")
	}
	n.resource = owner
	n.critical = true
	n.webhook = data{"event": "restart_limit_reached", "success": false, "message": n.title, "application_name": name, "application_uuid": r.UUID(), "resource_name": name, "resource_uuid": r.UUID(), "restart_count": count, "max_restart_count": maxCount, "url": url, "project": p.Str("name"), "environment": e.Str("name"), "fqdn": fqdn}
	text := fmt.Sprintf("%s has been stopped after %d restarts (limit: %d)", name, count, maxCount)
	n.discordTitle = ":warning: Restart limit reached"
	n.discord = text + ".\n\n[Open Resource in Coolify](" + url + ")"
	n.slack = text + "\n\n*Project:* " + p.Str("name") + "\n*Environment:* " + e.Str("name") + "\n*Resource URL:* " + url
	n.telegram = "Coolify: " + text + "."
	n.pushTitle = n.title
	n.push = html.EscapeString(text) + "."
	n.button("Open Resource in Coolify", url)
	n.mail = email(fmt.Sprintf("Coolify: %s stopped - restart limit reached (%d/%d)", name, count, maxCount), text+".\n\n"+url)
	return n, nil
}
