package notify

import (
	"errors"
	"fmt"
	"html"
	"slices"
	"strings"

	"jangada/internal/access"
	"jangada/internal/app"
	"jangada/internal/store"
)

func (n notice) certificates(a *app.App, j app.Job, base string) (notice, error) {
	rows, _ := j.Args["resources"].([]any)
	var names []string
	var list, links, chat strings.Builder
	urls := data{}
	for _, raw := range rows {
		ref, _ := raw.(data)
		table := store.String(ref["table"])
		if !slices.Contains(access.DatabaseTables, table) {
			continue
		}
		r := a.DB.Find(table, ref["id"])
		if team, ok := a.TeamOf(a.DB, r); !ok || team != j.Int("team") {
			continue
		}
		name, url := r.Str("name"), resourceURL(a.DB, base, r)
		names = append(names, name)
		urls[name] = url
		fmt.Fprintf(&list, "    <li>%s</li>\n", mailText(name))
		fmt.Fprintf(&links, "            <li><a href=\"%s\">%s</a></li>\n", html.EscapeString(url), mailText(name))
		fmt.Fprintf(&chat, "• %s: %s\n", name, url)
		n.field(name, "[View Resource]("+url+")", false)
		n.button("View "+name, url)
	}
	if len(names) == 0 {
		return n, errors.New("missing certificate resources")
	}
	first := "SSL certificates have been renewed for: " + strings.Join(names, ", ")
	const action = "These resources need to be redeployed manually for the new SSL certificates to take effect."
	n.webhook = data{"success": false, "event": n.event, "message": first + ". " + action, "resources": names, "urls": urls, "url": base}
	n.level, n.title = "warning", "🔒 SSL Certificates Renewed"
	n.discordTitle = n.title
	n.discord = first + ".\n\n**Action Required:** These resources need to be redeployed manually."
	n.slack = first + "\n\n**Action Required:** " + action + "\n\n**Resource URLs:**\n" + chat.String()
	n.telegram = "Jangada: " + first + ".\n\nAction Required: " + action
	n.pushTitle = "SSL Certificates Renewed"
	n.push = mailText(first) + "<br/><br/><b>Action Required:</b> " + action
	n.mail = email("Jangada: [Action Required] SSL Certificates Renewed - Manual Redeployment Needed", first+".\n\n"+action+"\n\n"+chat.String())
	n.mail.html = mailHTML(`<h2>SSL Certificates Renewed</h2>
<p>SSL certificates have been renewed for the following resources:</p>
<ul>
`+list.String()+`</ul>
<div style="margin: 20px 0; padding: 15px; background-color: #fff3cd; border: 1px solid #ffeeba; border-radius: 4px;">
    <strong>⚠️ Action Required:</strong> `+action+` Please do this in the next few days to ensure your database connections remain accessible.
</div>
<p>The old SSL certificates will remain valid for approximately 14 more days, as we renew certificates 14 days before their expiration.</p>
<div style="margin-top: 20px;">
    <p>You can redeploy these resources here:</p>
    <ul>
`+links.String()+`        </ul>
</div>`) + " \n"
	return n, nil
}

func (n notice) proxy(targets []data, base string) (notice, error) {
	count := fmt.Sprint(len(targets))
	heading := "Traefik proxy outdated on " + count + " server(s)"
	const reason = "Update recommended for security and features."
	const tip = "It is recommended to test before switching the production version."
	var rows, slack, links, items strings.Builder
	for _, target := range targets {
		name := store.String(target["name"])
		version := "v" + strings.TrimPrefix(store.String(target["current_version"]), "v") + " → v" + strings.TrimPrefix(store.String(target["latest_version"]), "v") + " (patch update available)"
		if target["update_type"] == "minor_upgrade" {
			version = "v" + strings.TrimPrefix(store.String(target["current_version"]), "v") + " → " + store.String(target["upgrade_target"]) + " (minor upgrade available)"
		}
		link := base + "/server/" + store.String(target["uuid"]) + "/proxy"
		fmt.Fprintf(&rows, "• %s: %s\n\n", name, version)
		fmt.Fprintf(&slack, "• `%s`: %s\n\n", name, version)
		links.WriteString(link + "\n")
		fmt.Fprintf(&items, "<li><a href=\"%s\"><strong>%s</strong></a>: %s</li>\n", html.EscapeString(link), mailText(name), mailText(version))
	}
	n.title = "Jangada: Traefik proxy outdated"
	n.discordTitle = ":warning: " + n.title
	n.discord = "**" + count + " server(s)** running outdated Traefik proxy. " + reason + "\n\n**Affected servers:**\n" + rows.String() + "⚠️ " + tip
	n.slack = heading + "!\n*Affected servers:*\n" + slack.String() + ":warning: " + tip
	n.telegram = "⚠️ Jangada: " + heading + "!\n\n" + reason + "\n📊 Affected servers:\n" + rows.String() + "⚠️ " + tip
	n.pushTitle = "Traefik proxy outdated"
	n.push = mailText(heading + "!\nAffected servers:\n" + rows.String() + tip)
	n.mail = email("Jangada: "+heading, heading+"\n\n"+rows.String()+tip+"\n\n"+strings.TrimSpace(links.String()))
	n.mail.html = mailHTML(`<p>` + count + ` server(s) are running outdated Traefik proxy. ` + reason + `</p>
<h2>Affected Servers</h2>
<ul>
` + items.String() + `</ul>
<h2>Recommendation</h2>
<p>It is recommended to test the new Traefik version before switching it in production environments. You can update your proxy configuration by clicking on any server name above.</p>
<h2>Next Steps</h2>
<ol>
<li>Review the <a href="https://github.com/traefik/traefik/releases">Traefik release notes</a> for changes</li>
<li>Test the new version in a non-production environment</li>
<li>Update your proxy configuration when ready (<a href="https://coolify.io/docs/core/networking/proxy/traefik/update">how to update Traefik</a>)</li>
<li>Monitor services after the update</li>
</ol>
<hr />
<p>Click on any server name above to manage its proxy settings.</p>`)
	return n, nil
}

func (n notice) patches(j app.Job, name string) (notice, error) {
	p, _ := j.Args["patch_data"].(data)
	if n.resource != nil {
		reason := store.String(p["error"])
		if reason == "" {
			reason = j.Str("message")
		}
		if reason != "" {
			link := store.String(n.webhook["url"]) + "/security/patches"
			n.webhook["url"], n.webhook["event"], n.webhook["error"] = link, "server_patch_check_error", reason
			n.title = "Server patch check failed on " + name
			n.webhook["message"] = n.title
			n.discordTitle, n.pushTitle = n.title, n.title
			n.discord = reason + "\n\n" + link
			n.slack, n.telegram, n.push = n.discord, n.title+"\n"+reason, mailText(reason)
			n.button("Manage Server Patches", link)
			n.mail = email("Jangada: "+n.title, n.discord)
			return n, nil
		}
	}
	if n.resource == nil || p == nil {
		return n, errors.New("missing server patch data")
	}
	link := store.String(n.webhook["url"]) + "/security/patches"
	total, security := store.ToInt(p["total_updates"]), store.ToInt(p["security_updates"])
	os, manager := app.Headline(store.String(p["osId"])), store.String(p["package_manager"])
	updates, _ := p["updates"].([]any)
	critical, _ := p["critical_packages"].([]any)
	w := n.webhook
	w["url"], w["total_updates"], w["security_updates"] = link, total, security
	w["updates"], w["critical_packages_count"], w["os_id"], w["package_manager"] = append([]any{}, updates...), len(critical), p["osId"], manager
	w["automatic_security_updates"], w["reboot_required"] = store.ToBool(p["automatic_security_updates"]), p["reboot_required"]
	summary := fmt.Sprintf("• OS: %s\n• Package Manager: %s\n• Total Updates: %d\n• Security Updates: %d\n• Other Updates: %d\n\n", os, manager, total, security, total-security)
	heading := fmt.Sprintf("[ACTION REQUIRED] %d server patches available on %s", total, name)
	n.title = "Jangada: [ACTION REQUIRED] Server patches available"
	n.discordTitle = ":warning: " + n.title + " on " + name
	n.discord = fmt.Sprintf("**%d package updates** available for server %s\n\n**Summary:**\n", total, name) + summary
	n.slack = fmt.Sprintf("%d server patches available on '%s'!\n\n*Summary:*\n", total, name) + summary + "\n:link: <" + link + "|Manage Server Patches>"
	n.telegram = "🔧 Jangada: " + heading + "!\n\n📊 Summary:\n" + summary
	n.pushTitle = "Server patches available"
	n.push = mailText(heading + "!\n\nSummary:\n" + summary)
	n.button("Manage Server Patches", link)
	subject := "Jangada: " + heading
	if security > 0 {
		subject += fmt.Sprintf(" (%d security)", security)
	}
	n.mail = email(subject, summary+link)
	var items strings.Builder
	for _, row := range updates {
		fmt.Fprintf(&items, "<p>%s</p>\n", mailText(store.String(row)))
	}
	note := "No critical packages requiring container restarts detected."
	if len(critical) > 0 {
		note = fmt.Sprintf("%d critical packages.", len(critical))
	}
	n.mail.html = mailHTML(fmt.Sprintf(`<p>%d package updates are available for your server %s.</p>
<h2>Summary</h2>
<ul>
<li>Operating System: %s</li>
<li>Package Manager: %s</li>
<li>Total Updates: %d</li>
<li>Security Updates: %d</li>
<li>Other Updates: %d</li>
</ul>
<h2>Available Updates</h2>
%s<h2>Security Considerations</h2>
<p>Some of these updates may include important security patches. We recommend reviewing and applying these updates promptly.</p>
<h3>Critical packages that may require container/server/service restarts:</h3>
<p>%s</p>
<h2>Next Steps</h2>
<ol>
<li>Review the available updates</li>
<li>Plan maintenance window if critical packages are involved</li>
<li>Apply updates through the Jangada dashboard</li>
<li>Monitor services after updates are applied</li>
</ol>
<hr />
<p>You can manage server patches in your <a href="%s">Jangada Dashboard</a>.</p>`, total, mailText(name), mailText(os), mailText(manager), total, security, total-security, items.String(), note, html.EscapeString(link)))
	return n, nil
}
