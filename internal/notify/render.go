package notify

import (
	"errors"
	"fmt"
	"html"
	"jangada/internal/app"
	"jangada/internal/store"
	"strings"
)

type notice struct {
	withoutOutput                                                                message
	ability                                                                      string
	critical                                                                     bool
	event, level, title, slack, discordTitle, discord, telegram, pushTitle, push string
	fields, buttons                                                              []data
	webhook                                                                      data
	resource                                                                     *store.Row
	mail                                                                         message
}

var events = map[string][2]string{
	"reachable": {"server_reachable", "Server revived"}, "unreachable": {"server_unreachable", "Server unreachable"},
	"high_disk_usage": {"server_disk_usage", "High disk usage detected"}, "host_key_changed": {"server_unreachable", "SSH host key changed"},
	"force_enabled": {"server_force_enabled", "Server enabled again"}, "force_disabled": {"server_force_disabled", "Server disabled"},
	"server_patch_check": {"server_patch", "Server patches available"}, "traefik_version_outdated": {"traefik_outdated", "Traefik proxy outdated"},
	"docker_cleanup_failed": {"docker_cleanup_failure", "Docker cleanup job failed"}, "docker_cleanup_success": {"docker_cleanup_success", "Docker cleanup job succeeded"},
	"deployment_success": {"deployment_success", "New version successfully deployed"}, "deployment_failed": {"deployment_failure", "Deployment failed"},
	"status_changed": {"status_change", "Resource stopped"}, "restart_limit_reached": {"restart_limit_reached", "Restart limit reached"}, "container_restarted": {"status_change", "Resource restarted automatically"},
	"backup_success": {"backup_success", "Database backup successful"}, "backup_failed": {"backup_failure", "Database backup failed"}, "backup_missing": {"backup_failure", "Scheduled database backup missing"}, "backup_success_with_s3_warning": {"backup_failure", "Database backup succeeded locally, S3 upload failed"},
	"volume_backup_success": {"backup_success", "Storage backup successful"}, "volume_backup_failed": {"backup_failure", "Storage backup failed"}, "volume_backup_missing": {"backup_failure", "Scheduled storage backup missing"}, "recovery_failed": {"backup_failure", "Storage backup recovery failed"},
	"task_success": {"scheduled_task_success", "Scheduled task succeeded"}, "task_failed": {"scheduled_task_failure", "Scheduled task failed"},
	"api_token_expiring_notification": {"api_token_expiring", "API token expiring soon"}, "api_token_failing_notification": {"api_token_failing", "API token sends many failed requests"},
	"general_notification": {"general", "Coolify Notification"}, "test": {"test", "Test Success"},
	"vulnerability_digest": {"image_vulnerabilities", "Image vulnerabilities"}, "exploited_problem_found": {"image_vulnerabilities", "Exploited vulnerability found"},
	"hetzner_deletion_failed": {"hetzner_deletion_failure", "Failed to delete Hetzner server"}, "ssl_expiration_notification": {"ssl_certificate_renewal", "SSL Certificates Renewed - Manual Redeployment Needed"},
	"scheduled_job_recovered": {"scheduled_task_failure", "Scheduled job recovered"},
}

func render(a *app.App, j app.Job) (notice, error) {
	event := j.Str("event")
	if event == "application_restart_limit_reached" {
		event = "restart_limit_reached"
	}
	pair, ok := events[event]
	if !ok {
		return notice{}, errors.New("unknown notification")
	}
	n := notice{event: pair[0], title: pair[1], buttons: []data{}, level: "error"}
	base := strings.TrimRight(a.URL, "/")
	if fqdn := a.Settings().Str("fqdn"); fqdn != "" {
		base = strings.TrimRight(fqdn, "/")
	}
	success := strings.HasSuffix(event, "_success") || event == "reachable" || event == "test" || event == "force_enabled" || event == "scheduled_job_recovered"
	if success {
		n.level = "success"
	}
	w := data{"event": event, "success": success, "message": n.title}
	n.webhook = w
	text := j.Str("message")
	subject := n.title
	var name string
	var gate data
	if j.Args["server"] != nil {
		s := a.DB.One("servers", "team_id = ? AND id = ?", j.Int("team"), j.Int("server"))
		if s == nil {
			return n, errors.New("unknown server")
		}
		n.resource = s
		name = s.Str("name")
		w["server_name"], w["server_uuid"], w["url"] = name, s.UUID(), base+"/server/"+s.UUID()
	}
	if j.Args["task"] != nil {
		t := a.DB.One("scheduled_tasks", "team_id = ? AND id = ?", j.Int("team"), j.Int("task"))
		if t == nil {
			return n, errors.New("unknown task")
		}
		n.resource = t
		name = t.Str("name")
		w["task_name"], w["task_uuid"], w["output"] = name, t.UUID(), j.Args["output"]
		for _, key := range []string{"application", "service"} {
			if p := a.DB.Find(key+"s", t.Get(key+"_id")); p != nil {
				w[key+"_uuid"] = p.UUID()
				n.resource = p
				if team, ok := a.TeamOf(a.DB, p); !ok || team != j.Int("team") {
					return n, errors.New("unknown task owner")
				}
				if url := resourceURL(a.DB, base, p); url != "" {
					w["url"] = url + "/tasks/" + t.UUID()
				}
			}
		}
		if event == "task_failed" {
			w["consecutive_failures"] = t.Int("consecutive_failures")
			if j.Bool("disabled") {
				w["message"], w["event"] = "Scheduled task disabled", "task_disabled"
			}
		}
		if j.Str("url") != "" && w["url"] == nil {
			w["url"] = j.Str("url")
		}
	}
	if j.Args["application"] != nil {
		r := a.DB.Find("applications", j.Int("application"))
		team, found := a.TeamOf(a.DB, r)
		if !found || team != j.Int("team") {
			return n, errors.New("unknown application")
		}
		n.resource = r
		name = r.Str("name")
		e := a.DB.Find("environments", r.Int("environment_id"))
		p := a.DB.Find("projects", e.Int("project_id"))
		w["application_name"], w["application_uuid"], w["project"], w["environment"] = name, r.UUID(), p.Str("name"), e.Str("name")
		if strings.HasPrefix(event, "deployment_") {
			if fqdn, _, _ := strings.Cut(r.Str("fqdn"), ","); fqdn != "" {
				w["fqdn"] = fqdn
			}
			uuid := j.Str("deployment_uuid")
			if d := a.DB.One("application_deployment_queues", "application_id = ? AND id = ?", r.ID(), j.Int("deployment")); d != nil {
				uuid = d.Str("deployment_uuid")
				gate = d.Map("scan_gate_result")
				if pr := d.Int("pull_request_id"); pr > 0 {
					if preview := a.DB.One("application_previews", "application_id = ? AND pull_request_id = ?", r.ID(), pr); preview != nil {
						w["pull_request_id"] = pr
						w["preview_fqdn"] = preview.Get("fqdn")
					}
				}
			}
			w["deployment_uuid"], w["deployment_url"] = uuid, base+"/project/"+p.UUID()+"/environment/"+e.UUID()+"/application/"+r.UUID()+"/deployment/"+uuid
		}
	}
	if strings.HasPrefix(event, "backup_") || strings.HasPrefix(event, "volume_backup_") || event == "recovery_failed" {
		if err := n.backup(a, j, base); err != nil {
			return n, err
		}
		return n, nil
	}
	switch event {
	case "test":
		w["message"], w["url"] = "This is a test webhook notification from Coolify.", base
		n.title = "Test Slack Notification"
		n.slack = "This is a test Slack notification from Coolify."
		n.discordTitle = ":white_check_mark: Test Success"
		n.discord = "This is a test Discord notification from Coolify. :cross_mark: :warning: :information_source:"
		n.fields = []data{{"name": "Dashboard", "value": "[Link](" + base + ")", "inline": true}}
		n.pushTitle = "Test Pushover Notification"
		n.push = "This is a test Pushover notification from Coolify."
		n.telegram = "Coolify: This is a test Telegram notification from Coolify."
		n.buttons = []data{{"text": "Go to your dashboard", "url": base}}
		subject = "Test Email"
		text = "If you are seeing this, it means that your Email settings are correct."
	case "reachable":
		w["event"] = n.event
		subject = "Server (" + name + ") revived."
		n.discordTitle = ":white_check_mark: Server '" + name + "' revived"
		n.discord = "All automations & integrations are turned on again!"
		n.slack = "Server '" + name + "' revived.\n" + n.discord
		n.push = "Server '" + html.EscapeString(name) + "' revived. " + n.discord
		n.telegram = "Coolify: Server '" + name + "' revived. " + n.discord
		text = "Your server (" + name + ") was offline for a while, but it is back online now. All automations & integrations are turned on again."
	case "unreachable":
		w["event"] = n.event
		subject = "Your server (" + name + ") is unreachable."
		const important = "We automatically try to revive your server and turn on all automations & integrations."
		n.discord = "Your server '" + name + "' is unreachable."
		n.fields = []data{{"name": "IMPORTANT", "value": important, "inline": false}}
		n.telegram = "Coolify: " + n.discord + " All automations & integrations are turned off! Please check your server! IMPORTANT: " + important
		n.slack = n.discord + "\nAll automations & integrations are turned off!\n\n*IMPORTANT:* " + important
		n.push = "Your server '" + html.EscapeString(name) + "' is unreachable.<br/>All automations & integrations are turned off!<br/><br/><b>IMPORTANT:</b> " + important
		text = "Coolify cannot connect to your server (" + name + "). Please check your server and make sure it is running.\n\nAll automations & integrations are turned off!\n\nIMPORTANT: " + important + "\n\nIf you have any questions, please contact us."
	case "restart_limit_reached":
		return n.restart(a, j, base)
	case "traefik_version_outdated":
		if n.resource != nil {
			info := n.resource.Map("traefik_outdated_info")
			target := data{"name": name, "uuid": n.resource.UUID(), "current_version": "unknown", "latest_version": "unknown", "update_type": "patch_update"}
			for from, to := range map[string]string{"current": "current_version", "latest": "latest_version", "type": "update_type", "upgrade_target": "upgrade_target", "newer_branch_target": "newer_branch_target", "newer_branch_latest": "newer_branch_latest"} {
				if info[from] != nil {
					target[to] = info[from]
				}
			}
			n.webhook = data{"success": false, "message": n.title, "event": event, "affected_servers_count": 1, "servers": []data{target}}
			n.level = "warning"
			text = fmt.Sprintf("%s: %s → %s", name, target["current_version"], target["latest_version"])
		}
	case "high_disk_usage":
		threshold := j.Args["threshold"]
		if threshold == nil {
			threshold = j.Args["server_disk_usage_notification_threshold"]
		}
		w["disk_usage"], w["threshold"] = j.Args["disk_usage"], threshold
		n.critical = true
		n.discord = "Server '" + name + "' high disk usage detected!"
		disk, limit := j.Str("disk_usage")+"%", store.String(threshold)+"%"
		advanced := store.String(w["url"]) + "#advanced"
		const docs = "https://coolify.io/docs/knowledge-base/server/automated-cleanup"
		n.field("Disk usage", disk, true)
		n.field("Threshold", limit, true)
		n.field("What to do?", "[Link]("+docs+")", true)
		n.field("Change Settings", "[Threshold]("+advanced+") | [Notification]("+base+"/notifications/discord)", false)
		n.slack = n.discord + "\nDisk usage: " + disk + "\nThreshold: " + limit + "\n\nPlease cleanup your disk to prevent data-loss.\nTips for cleanup: " + docs + "\nChange settings:\n- Threshold: " + advanced + "\n- Notifications: " + base + "/notifications/slack"
		n.push = "Server '" + html.EscapeString(name) + "' high disk usage detected!<br/><br/><b>Disk usage:</b> " + disk + ".<br/><b>Threshold:</b> " + limit + ".<br/>Please cleanup your disk to prevent data-loss."

		subject = "Server (" + name + ") high disk usage detected!"
		text = fmt.Sprintf("Server '%s' high disk usage detected!\nDisk usage: %s%%. Threshold: %s%%.\nPlease cleanup your disk to prevent data-loss.\nHere are some tips: https://coolify.io/docs/knowledge-base/server/automated-cleanup.", name, j.Str("disk_usage"), store.String(threshold))
	case "docker_cleanup_failed", "docker_cleanup_success":
		subject = n.title + " on " + name
		if !success {
			subject = "[ACTION REQUIRED] " + subject
		}
		text = subject + "!\n\n" + text
	case "deployment_success", "deployment_failed":
		n.deployment(name, success, gate)
		return n, nil
	case "status_changed":
		for _, key := range []string{"service_application", "service_database"} {
			if j.Args[key] == nil {
				continue
			}
			part := a.DB.Find(key+"s", j.Int(key))
			if team, ok := a.TeamOf(a.DB, part); !ok || team != j.Int("team") {
				return n, errors.New("unknown service container")
			}
			name = part.Str("name")
			n.resource = a.DB.Find("services", part.Int("service_id"))
			w["resource_name"], w["resource_uuid"] = name, part.UUID()
		}
		subject = name + " has stopped"
		text = subject + "."
	case "task_success", "task_failed":
		t := a.DB.Find("scheduled_tasks", j.Int("task"))
		if t == nil {
			return n, errors.New("unknown task")
		}
		n.task(t, j, success)
		return n, nil
	case "api_token_expiring_notification", "api_token_failing_notification":
		n.level = "warning"
		token := "API token '" + j.Str("token_name") + "'"
		w["event"], w["token_name"], w["url"] = n.event, j.Str("token_name"), base+"/security/api-tokens"
		n.buttons = []data{{"text": "Manage API tokens", "url": w["url"]}}
		if n.event == "api_token_expiring" {
			subject = token + " expires on " + j.Str("expires_at")
			text = subject + ". Rotate this token before it expires to avoid API outages."
			w["expires_at"] = j.Str("expires_at")
		} else {
			subject = token + " sends many failed requests"
			text = token + " sent " + j.Str("failed_requests") + " failed requests in one minute. Coolify now answers its requests with 429 (Too Many Requests) until the failures stop."
			w["failed_requests"], w["last_request"] = j.Args["failed_requests"], j.Str("last_request")
		}
		w["message"] = text
		n.pushTitle = n.title
		n.title = "🔑 " + n.title
		n.discordTitle = n.title
	case "vulnerability_digest", "exploited_problem_found":
		return n.security(a, j, base)
	case "general_notification":
		n.level = "info"
		w["message"] = text
	case "host_key_changed":
		w["event"] = "server_ssh_host_key_changed"
	case "force_enabled", "force_disabled", "ssl_expiration_notification":
		w["event"] = n.event

	}
	if text == "" {
		text = n.title
		if name != "" {
			text += ": " + name
		}
	}
	if n.discordTitle == "" {
		n.discordTitle = ":cross_mark: " + n.title
		if success {
			n.discordTitle = ":white_check_mark: " + n.title
		}
	}
	if n.discord == "" {
		n.discord = text
	}
	if n.slack == "" {
		n.slack = text
	}
	if n.pushTitle == "" {
		n.pushTitle = n.title
	}
	if n.push == "" {
		n.push = html.EscapeString(text)
	}
	if n.telegram == "" {
		n.telegram = "Coolify: " + text
	}
	n.mail = email("Coolify: "+subject, text)
	return n, nil
}
