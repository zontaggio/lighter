package notify

import (
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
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

// brief cuts an output for chats. They refuse a message that is too long (a Discord field takes 1024 characters, Pushover
// 1024 in all), so nobody would hear of the failure. The start often names the step, the end the error.
func brief(output string) string {
	const most = 700
	if r := []rune(output); len(r) > most {
		return string(r[:most/2]) + "\n[... cut ...]\n" + string(r[len(r)-most/2:])
	}
	return output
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
	n.push = "Lighter: " + title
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
			summary += "While it keeps failing, you get at most one notification each day. After 10 failures in a row over more than 24 hours, Lighter disables the task."
		}
		subject = "[ACTION REQUIRED] " + title
		detail = title + "\n\n" + summary
		full = detail + "\n\nLast error:\n\n" + output
		n.discordTitle = ":cross_mark: " + n.title
		n.discord = detail
		n.slack = detail
		n.telegram = "Lighter: " + detail + "\n\nOutput: " + brief(output)
		n.push = html.EscapeString(title) + "<br/>" + html.EscapeString(summary) + "<br/>"
		if output != "" {
			n.push += "<br/><b>Error Output:</b>" + html.EscapeString(brief(output))
			n.slack += "\n\n*Error Output:* " + brief(output)
		}
	}
	n.pushTitle = n.title
	if url != "" {
		n.field("Scheduled task", "[Link]("+url+")", false)
		n.button("Open task in Lighter", url)
		n.slack += "\n\n*Task URL:* " + url
		link := "\n\nClick [here](" + url + ") to view the task."
		detail += link
		full += link
	}
	n.withoutOutput = email("Lighter: "+subject, detail)
	n.mail = email("Lighter: "+subject, full)
	if output != "" {
		block := "<pre>\n" + mailText(output) + "\n</pre>"
		n.mail.html = strings.Replace(n.mail.html, "<p>"+strings.ReplaceAll(mailText(output), "\n\n", "</p>\n<p>")+"</p>", block, 1)
	}
	if url != "" {
		for _, m := range []*message{&n.mail, &n.withoutOutput} {
			m.html = strings.Replace(m.html, "[here]("+mailText(url)+")", "<a href=\""+html.EscapeString(url)+"\">here</a>", 1)
		}
	}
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
			n.telegram = "Lighter: " + n.push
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
		n.telegram = "Lighter: Deployment failed of " + name + " (" + domain + "): "
		n.push = "Deployment failed for " + name
		if pr != "" {
			n.title = "Pull request #" + pr + " deployment failed"
			subject = "Deployment failed of pull request #" + pr + " of " + name + "."
			n.telegram = "Lighter: Pull request #" + pr + " of " + name + " (" + domain + ") deployment failed: "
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
		n.telegram = "Lighter: " + n.title + " (" + name + "): "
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
	n.mail = email("Lighter: "+subject, subject+"\n\nDeployment logs: "+url)
	if gate["blocked"] != true {
		intro := "A new version of " + mailText(name) + " is available"
		if !success {
			intro = "Failed to deploy a new version of " + mailText(name)
		}
		if pr != "" {
			intro = "Pull request #" + pr + " of " + mailText(name) + " deployed successfully"
			if !success {
				intro = "Failed to deploy a pull request #" + pr + " of " + mailText(name)
			}
		}
		if strings.HasPrefix(domain, "https://") || strings.HasPrefix(domain, "http://") {
			intro += " at <a href=\"" + html.EscapeString(domain) + "\">" + mailText(domain) + "</a> "
		}
		n.mail.html = mailHTML("<p>" + intro + ".</p>\n<p><a href=\"" + html.EscapeString(url) + "\">View Deployment Logs</a></p>")
	}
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
		n.schedule = b
		frequency = b.Str("frequency")
		if !volume && b.Str("database_type") == "instance" && b.Int("team_id") == 0 {
			name, dbName, url = "Instance Backup", "SQLite", base+"/settings/backup"
		} else {
			r = app.Morph(a.DB, b, relation)
		}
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
	label := map[string]string{"scheduled": "Scheduled", "manual": "Manual", "before_update": "Before Lighter update"}[trigger]
	if volume {
		w["resource_name"] = name
		w["storage"] = storage
		n.button("Open resource in Lighter", url)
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
	subject, summary := n.title, ""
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
		n.level, n.critical = "warning", true
		subject = "[ACTION REQUIRED] No recent backup for " + name
		summary = fmt.Sprintf("The enabled backup schedule for %s has produced no executions in the last %d day(s).", name, w["days"])
		if volume {
			subject = "[ACTION REQUIRED] No recent storage backup for " + name
			summary = fmt.Sprintf("The enabled storage backup schedule for %s (%s) has produced no executions in the last %d day(s).", storage, name, w["days"])
		}
	case "recovery_failed":
		if x == nil {
			return errors.New("missing recovery execution")
		}
		w["event"] = "volume_backup_recovery_failed"
		w["execution_uuid"] = x.UUID()
		w["reason"] = x.Get("recovery_error")
		w["containers_stopped"] = x.Bool("stop_recovery_pending")
		reason := map[string]string{"s3_auth": "S3 credentials were rejected", "s3_bucket": "S3 bucket is missing", "remote_command": "A command on the server failed"}[x.Str("recovery_error")]
		if reason == "" {
			reason = "Unknown error"
		}
		n.critical = x.Bool("stop_recovery_pending")
		subject = "[ACTION REQUIRED] Storage backup recovery FAILED for " + name
		summary = "Recovery after the storage backup of " + storage + " (" + name + ") failed: " + reason + "."
		if n.critical {
			summary += " The containers stopped for the backup are still stopped, and new backups of this storage are skipped until you retry the recovery."
		} else {
			summary += " The partial S3 upload was not removed. Retry the recovery after fixing the S3 storage."
		}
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
			n.field("Output", brief(output), false)
		} else if event == "volume_backup_success" {
			subject = "Storage backup successfully done for " + name
			w["warning"] = nil
			w["upload_failed"] = j.Bool("upload_failed")
			if output != "" {
				n.event = "backup_failure"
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
			n.field("Storage Error", brief(output), false)
			n.title = "Database backup succeeded locally, storage upload failed"
			subject = "Backup succeeded locally but the storage upload failed for " + name
			summary = prefix + " was created successfully on local storage, but failed to upload to the backup storage."
		}
		n.slack = summary + "\n\n*Frequency:* " + frequency
		n.telegram = "Lighter: " + strings.Replace(strings.Replace(summary, " has FAILED.", " was FAILED.", 1), " was ", " with frequency of "+frequency+" was ", 1)
		n.push = html.EscapeString(strings.Replace(summary, " has FAILED.", " was FAILED", 1)) + "<br/><br/><b>Frequency:</b> " + html.EscapeString(frequency) + "."
		if volume {
			n.telegram = "Lighter: " + summary + "\n\nFrequency: " + frequency
			n.push = html.EscapeString(summary) + "<br/><br/><b>Frequency:</b> " + html.EscapeString(frequency) + "."
		} else {
			n.slack += "\n\n*Trigger:* " + label
			n.telegram += "\nTrigger: " + label
			n.push += "<br/><b>Trigger:</b> " + label
		}
		if event == "backup_success_with_s3_warning" {
			n.slack += "\n\n*Storage Error:* " + brief(output)
			n.telegram = "Lighter: " + prefix + " with frequency of " + frequency + " succeeded locally but failed to upload to the backup storage.\nTrigger: " + label + "\n\nStorage Error:\n" + brief(output)
			n.push += "<br/><b>Storage Error:</b> " + html.EscapeString(brief(output))
		}
		if n.critical {
			n.slack += "\n\n*Error Output:* " + brief(output)
			n.telegram += "\n\nReason:\n" + brief(output)
			n.push += "<br/><b>Reason:</b> " + html.EscapeString(brief(output))
		}
		if volume {
			n.slack += "\n\n<" + url + "|Open resource in Lighter>"
		}
	}
	n.discord = summary
	n.discordTitle = map[string]string{"success": ":white_check_mark: ", "error": ":cross_mark: ", "warning": ":warning: "}[n.level] + n.title
	n.pushTitle = n.title
	if n.slack == "" {
		n.slack = summary
		n.telegram = "Lighter: " + summary
		n.push = html.EscapeString(summary)
	}
	text := summary
	if event == "recovery_failed" {
		n.title = "Lighter: [ACTION REQUIRED] " + n.title
		n.telegram = "Lighter: [ACTION REQUIRED] " + summary
		n.push = "[ACTION REQUIRED] " + html.EscapeString(summary)
	}
	if strings.HasSuffix(event, "_missing") {
		text += "\n\nThis schedule has never produced an execution."
		if last := w["last_execution_at"]; last != nil {
			text = summary + "\n\nLast execution: " + store.String(last)
		}
	} else if event != "recovery_failed" {
		if volume {
			text += "\n\nFrequency: " + frequency
		} else {
			text = strings.Replace(strings.Replace(summary, " has FAILED.", " was FAILED.", 1), " was ", " with frequency of "+frequency+" was ", 1)
			text = strings.Replace(text, "was created successfully on local storage, but", "succeeded locally but", 1)
			text += "\n\nTrigger: " + label
		}
	}
	link := ""
	if volume {
		n.field("Resource", "[Link]("+url+")", false)
		if !strings.Contains(n.slack, "|Open resource in Lighter>") {
			n.slack += "\n\n<" + url + "|Open resource in Lighter>"
		}
		link = "\n<p>Click <a href=\"" + html.EscapeString(url) + "\">here</a> to open the resource.</p>"
	}
	renderMail := func(details, extra string) message {
		m := email("Lighter: "+subject, text+details)
		m.html = mailHTML("<p>" + strings.ReplaceAll(mailText(text), "\n\n", "</p>\n<p>") + "</p>" + extra + link)
		if link != "" {
			m.text += "\n\nOpen resource in Lighter: " + url
		}
		return m
	}
	n.mail = renderMail("", "")
	if event == "backup_missing" {
		n.mail.html = mailText(text) + "\n"
	}
	if output != "" {
		n.ability = "viewSensitive"
		n.withoutOutput = n.mail
		if volume && event == "volume_backup_success" {
			text = strings.TrimSuffix(summary, " "+output) + "\n\nFrequency: " + frequency
			n.withoutOutput = renderMail("", "")
		}
		if event == "backup_success_with_s3_warning" {
			n.mail = renderMail("\n\nStorage Error: "+output, "\n<p>Storage Error: "+mailText(output)+"</p>")
		} else if strings.HasSuffix(event, "_failed") {
			const reminder = "While it keeps failing, you get at most one notification each day."
			n.mail = renderMail("\n\nReason:\n\n"+output+"\n\n"+reminder, "\n<h3>Reason</h3>\n<p>"+mailText(output)+"</p>\n<p>"+reminder+"</p>")
		}
	}
	return nil
}

var discordMark = regexp.MustCompile(`([\\*_~|>\[\]()#` + "`" + `])`)

func discordText(s string) string { return discordMark.ReplaceAllString(s, `\$1`) }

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
	var body strings.Builder
	subject := ""
	if j.Str("event") == "vulnerability_digest" {
		body.WriteString("<p>Changes in the security status of your resources since the last digest.</p>\n")
		n.title = "Daily security digest"
		n.level = "warning"
		items, ends := []data{}, false
		var lines [4][]string
		line := func(slack, discord, push, plain string) {
			for i, v := range []string{slack, discord, push, plain} {
				lines[i] = append(lines[i], v)
			}
		}
		fit := func(lines []string, limit int, suffix string) string {
			size := len([]rune(suffix))
			for i, line := range lines {
				size += len([]rune(line)) + 1
				if size > limit-24 {
					return strings.Join(lines[:i], "\n") + fmt.Sprintf("\nAnd %d more.", len(lines)-i) + suffix
				}
			}
			return strings.Join(lines, "\n") + suffix
		}
		remaining := 10
		rows, _ := j.Args["resources"].([]any)
		for _, raw := range rows {
			v, _ := raw.(data)
			r := resolve(v)
			if r == nil {
				continue
			}
			link := resourceURL(a.DB, base, r) + "/vulnerabilities"
			items = append(items, data{"name": r.Str("name"), "uuid": r.UUID(), "url": link, "status": v["status"], "action": v["action"]})
			name := r.Str("name")
			badge := store.String(v["badge"])
			if badge == "" {
				badge = strings.ReplaceAll(store.String(v["status"]), "_", " ")
				if badge != "" {
					badge = strings.ToUpper(badge[:1]) + badge[1:]
				}
			}
			detail := ": " + badge + "."
			if action := store.String(v["action"]); action != "" {
				detail += " " + action
			}
			line("• <"+link+"|"+mailText(name)+">"+mailText(detail), "• ["+discordText(name)+"]("+link+")"+discordText(detail), "• <a href='"+html.EscapeString(link)+"'>"+mailText(name)+"</a>"+mailText(detail), "• "+name+detail+"\n  "+link)
			if len(items) == 1 {
				body.WriteString("<h2>Resources</h2>\n")
			}
			fmt.Fprintf(&body, "<h3><a href=\"%s\">%s</a></h3>\n<p>%s</p>\n", html.EscapeString(link), mailText(name), mailText(strings.TrimPrefix(detail, ": ")))
			why, _ := v["why"].([]any)
			for _, raw := range why {
				if remaining == 0 {
					break
				}
				f, _ := raw.(data)
				id := store.String(f["displayId"])
				label := mailText(id)
				if strings.HasPrefix(id, "CVE-") {
					label = `<a href="https://nvd.nist.gov/vuln/detail/` + html.EscapeString(id) + `">` + label + "</a>"
				}
				fmt.Fprintf(&body, "<p>%s (%s)</p>\n", mailText(store.String(f["title"])), label)
				remaining--
			}
		}
		if ignores, _ := j.Args["ignores"].([]any); len(ignores) > 0 {
			ending := "Some ignores end within 7 days."
			if len(ignores) == 1 {
				ending = "An ignore ends within 7 days."
			}
			line(ending, ending, ending, ending)
			body.WriteString("<h2>Ignores that end within 7 days</h2>\n<ul>\n")
			for _, raw := range ignores {
				v, _ := raw.(data)
				subject, on := store.String(v["id"]), "all resources"
				if pkg := store.String(v["package"]); subject == "" {
					subject = "Package " + pkg
				} else if pkg != "" {
					subject += " in " + pkg
				}
				if name := store.String(v["resource"]); name != "" {
					on = name
				}
				fmt.Fprintf(&body, "<li>%s on %s, ends on %s</li>\n", mailText(subject), mailText(on), store.String(v["expires_at"]))
			}
			body.WriteString("</ul>\n")
			ends = true
		}
		failing := []data{}
		ids, _ := j.Args["servers"].([]any)
		for _, id := range ids {
			r := a.DB.Find("servers", id)
			if r == nil || r.Int("team_id") != j.Int("team") {
				continue
			}
			name, link := r.Str("name"), base+"/server/"+r.UUID()
			const failed = "Image scans failed for 2 days on "
			line(failed+mailText(name)+".", failed+discordText(name)+".", failed+mailText(name)+".", failed+name+".")
			failing = append(failing, data{"name": name, "url": link})
			if len(failing) == 1 {
				body.WriteString("<h2>Servers whose scans failed for 2 days</h2>\n<ul>\n")
			}
			fmt.Fprintf(&body, "<li><a href=\"%s\">%s</a></li>\n", html.EscapeString(link), mailText(name))
		}
		if len(failing) > 0 {
			body.WriteString("</ul>\n")
		}
		if len(lines[0]) == 0 {
			return n, errors.New("unknown digest resources")
		}
		n.slack = fit(lines[0], 3000, "\n\n<"+url+"|Open security status>")
		n.discord = fit(lines[1], 4096, "\n\n[Open security status]("+url+")")
		n.push = fit(lines[2], 1024-len(url)-80, "")
		text = fit(lines[3], 4050, "")
		n.webhook = data{"success": false, "message": n.title, "event": "image_vulnerabilities_digest", "url": url, "resources": items, "ignores_ending": ends, "servers_failing": failing}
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
			action = j.Str("action")
			if action == "" {
				action = "Update the affected packages."
			}
			text += ". " + store.String(action)
		} else if j.Bool("check_needed") {
			n.title = "Check needed"
			status = "check_needed"
			text += ". Lighter could not check for a fixed version yet."
		} else {
			text += ", and no fixed version exists yet."
		}
		n.webhook = data{"success": false, "message": n.title, "event": "image_exploited_problem", "resource_name": r.Str("name"), "resource_uuid": r.UUID(), "url": url, "status": status, "text": text, "action": action}
		name := r.Str("name")
		detail := strings.TrimPrefix(text, name+": ")
		n.discord = "[" + discordText(name) + "](" + url + "): " + discordText(detail)
		n.slack = "<" + url + "|" + mailText(name) + ">: " + mailText(detail)
		n.push = html.EscapeString(text)
		subject = ": " + name
		if j.Int("count") == 1 {
			detail = strings.TrimPrefix(detail, "a ")
		}
		fmt.Fprintf(&body, "<p>A new check found security problems that attackers are using or are likely to use.</p>\n<h2>Resources</h2>\n<h3><a href=\"%s\">%s</a></h3>\n<p>%d %s</p>\n", html.EscapeString(url), mailText(name), j.Int("count"), mailText(detail))
		if reasons, _ := j.Args["why"].([]any); len(reasons) > 0 {
			body.WriteString("<ul>\n")
			for _, raw := range reasons {
				f, _ := raw.(data)
				id := store.String(f["displayId"])
				label := mailText(id)
				if strings.HasPrefix(id, "CVE-") {
					label = "<a href=\"https://nvd.nist.gov/vuln/detail/" + html.EscapeString(id) + "\">" + label + "</a>"
				}
				severity := strings.ToLower(store.String(f["severity"]))
				fmt.Fprintf(&body, "<li>%s %s: %s vulnerability (%s, %s).", mailText(store.String(f["package"])), mailText(store.String(f["version"])), mailText(severity), label, mailText(app.Headline(severity)))
				if store.ToBool(f["kev"]) {
					body.WriteString(" Used by attackers.")
				}
				body.WriteString("</li>\n")
			}
			body.WriteString("</ul>\n")
		}
	}
	n.button("Open security status", url)
	n.discordTitle, n.pushTitle = n.title, n.title
	n.telegram = "Lighter: " + n.title + "\n\n" + text
	n.mail = email("Lighter: "+n.title+subject, text+"\n\n"+url)
	n.mail.html = mailHTML(body.String() + "<hr />\n<p>See all results on the <a href=\"" + html.EscapeString(url) + "\">Security page</a>.</p>")
	return n, nil
}

func (n notice) restart(a *app.App, j app.Job, base string) (notice, error) {
	var r *store.Row
	if table := j.Str("database_table"); slices.Contains(access.DatabaseTables, table) && j.Args["database_id"] != nil {
		r = a.DB.Find(table, j.Int("database_id"))
	}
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
	}
	if r.Has("max_restart_count") {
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
	n.discord = text + ".\n\n[Open Resource in Lighter](" + url + ")"
	n.slack = text + "\n\n*Project:* " + p.Str("name") + "\n*Environment:* " + e.Str("name") + "\n*Resource URL:* " + url
	n.telegram = "Lighter: " + text + "."
	n.pushTitle = n.title
	n.push = html.EscapeString(text) + "."
	n.button("Open Resource in Lighter", url)
	n.mail = email(fmt.Sprintf("Lighter: %s stopped - restart limit reached (%d/%d)", name, count, maxCount), text+".\n\n"+url)
	n.mail.html = mailHTML(fmt.Sprintf("<p>%s has been automatically stopped after %d restarts (limit: %d).</p>\n<p>The application appears to be in a restart loop. Please investigate the issue and redeploy when ready.</p>\n<p><a href=\"%s\">Check what is going on</a>.</p>", mailText(name), count, maxCount, html.EscapeString(url)))
	return n, nil
}

var commitHash = regexp.MustCompile(`(?i)^[a-f0-9]{7,64}$`)

func (n *notice) commitDetails(db *store.DB, d *store.Row) {
	sha := strings.TrimSpace(d.Str("commit"))
	text := strings.TrimSpace(strings.ToValidUTF8(d.Str("commit_message"), "�"))
	if chars := []rune(text); len(chars) > 1000 {
		text = string(chars[:1000]) + "..."
	}
	var plain, block string
	if commitHash.MatchString(sha) {
		repo := n.resource.Str("git_repository")
		if strings.HasPrefix(repo, "git@") {
			repo = "https://" + strings.Replace(repo[4:], ":", "/", 1)
		}
		if !strings.Contains(repo, "://") {
			if source := app.Morph(db, n.resource, "source"); source != nil {
				repo = strings.TrimRight(source.Str("html_url"), "/") + "/" + repo
			}
		}
		link := sha[:7]
		if u, err := url.Parse(repo); err == nil && u.Hostname() != "" && (u.Scheme == "http" || u.Scheme == "https") {
			u.User = nil
			u.RawQuery = ""
			u.Fragment = ""
			u.RawPath = ""
			suffix := "/commit/"
			if strings.Contains(u.Hostname(), "bitbucket") {
				suffix = "/commits/"
			}
			u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), ".git") + suffix + sha
			link = `<a href="` + html.EscapeString(u.String()) + `">` + link + "</a>"
		}
		branch := ""
		if d.Int("pull_request_id") == 0 && !n.resource.Blank("git_branch") {
			branch = " on " + n.resource.Str("git_branch")
		}
		plain = "Commit: " + sha[:7] + branch + "\n\n"
		block = "<p><strong>Commit:</strong> " + link + mailText(branch) + "</p>\n"
	}
	if text != "" {
		plain += "Commit message:\n\n" + text + "\n\n"
		text = strings.ReplaceAll(text, "\r\n", "\n")
		block += "<p><strong>Commit message:</strong></p>\n<p>" + strings.NewReplacer("\n\n", "</p>\n<p>", "\n", "<br />\n").Replace(mailText(text)) + "</p>\n"
	}
	n.mail.text = strings.Replace(n.mail.text, "Deployment logs: ", plain+"Deployment logs: ", 1)
	i := strings.LastIndex(n.mail.html, "<p><a href=")
	if i < 0 {
		i = strings.LastIndex(n.mail.html, "<hr />")
	}
	if i >= 0 {
		n.mail.html = n.mail.html[:i] + block + n.mail.html[i:]
	}
}
