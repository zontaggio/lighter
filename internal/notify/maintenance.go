package notify

import (
	"cmp"
	"errors"
	"fmt"
	"html"
	"slices"
	"strings"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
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

// patchSummary describes the updates in one channel: the lines of the summary, the first updates, and those with a risk.
type patchSummary struct {
	head, sample, critical string
	show                   int
	code                   string // around a package name
	list                   bool   // names the critical packages
}

func (f patchSummary) text(summary string, updates, critical []any, end string) string {
	var out strings.Builder
	out.WriteString(f.head + summary + "\n")
	lines := func(rows []any, limit int, more string) {
		for i, raw := range rows {
			if i == limit {
				fmt.Fprintf(&out, "• ... and %d more %s\n", len(rows)-limit, more)
				break
			}
			u, _ := raw.(data)
			fmt.Fprintf(&out, "• %s: %s → %s\n", f.code+store.String(u["package"])+f.code, store.String(u["current_version"]), store.String(u["new_version"]))
		}
	}
	if len(updates) > 0 {
		out.WriteString(f.sample + "\n")
		lines(updates, f.show, "packages")
		if len(critical) > 0 {
			fmt.Fprintf(&out, "\n"+f.critical, len(critical))
			if f.list {
				out.WriteString("\n")
				lines(critical, 3, "critical packages")
			}
		}
	}
	return out.String() + end
}

func (n notice) patches(a *app.App, j app.Job, name string) (notice, error) {
	p, _ := j.Args["patch_data"].(data)
	if n.resource == nil || p == nil {
		return n, errors.New("missing server patch data")
	}
	link := store.String(n.webhook["url"]) + "/security/patches"
	osID, manager := cmp.Or(store.String(p["osId"]), "unknown"), cmp.Or(store.String(p["package_manager"]), "unknown")
	w, system := n.webhook, app.Headline(osID)
	w["url"], w["os_id"], w["package_manager"] = link, osID, manager
	reason := store.String(p["error"])
	if reason == "" {
		reason = j.Str("message")
	}
	if reason != "" {
		w["event"], w["error"], w["message"] = "server_patch_check_error", reason, "Failed to check patches"
		details := fmt.Sprintf("• OS: %s\n• Package Manager: %s\n• Error: ", system, manager)
		title := "[ERROR] Failed to check patches on " + name
		n.title = "Jangada: [ERROR] Server patch check failed"
		n.discordTitle, n.pushTitle = ":x: Jangada: "+title, "Server patch check failed"
		n.discord = fmt.Sprintf("**Failed to check for updates** on server %s\n\n**Error Details:**\n%s%s\n\n[Manage Server](%s)", name, details, reason, link)
		n.slack = fmt.Sprintf("Failed to check patches on '%s'!\n\n*Error Details:*\n%s`%s`\n\n\n:link: <%s|Manage Server>", name, details, reason, link)
		n.telegram = "❌ Jangada: " + title + "!\n\n📊 Error Details:\n" + details + reason + "\n\n"
		n.push = mailText(title + "!\n\nError Details:\n" + details + reason + "\n\n")
		n.button("Manage Server", link)
		n.mail = email("Jangada: "+title, "Failed to check for updates on server "+name+".\n\n"+details+reason+"\n\n"+link)
		return n, nil
	}
	total := store.ToInt(p["total_updates"])
	updates, _ := p["updates"].([]any)
	critical := []any{}
	for _, raw := range updates {
		if u, _ := raw.(data); store.String(u["risk"]) != "" {
			critical = append(critical, u)
		}
	}
	st := app.SettingsOf(a.DB, n.resource)
	automatic := st.Bool("is_auto_security_updates_enabled") && (manager == "apt" || manager == "dnf")
	w["total_updates"], w["security_updates"], w["updates"], w["critical_packages_count"] = total, p["security_updates"], append([]any{}, updates...), len(critical)
	w["automatic_security_updates"], w["reboot_required"] = automatic, p["reboot_required"]
	lines := []string{"OS: " + system, "Package Manager: " + manager, fmt.Sprintf("Total Updates: %d", total)}
	suffix := ""
	if p["security_updates"] != nil { // some package managers cannot tell
		security := store.ToInt(p["security_updates"])
		lines = append(lines, fmt.Sprintf("Security Updates: %d", security), fmt.Sprintf("Other Updates: %d", max(0, total-security)))
		if automatic {
			lines = append(lines, "Automatic security updates are configured to install security updates every day at "+st.Str("auto_security_updates_time")+" (server time). Other updates are not installed automatically.")
		}
		suffix = fmt.Sprintf(" (%d security)", security)
	}
	summary := "• " + strings.Join(lines, "\n• ") + "\n"
	heading := fmt.Sprintf("[ACTION REQUIRED] %d server patches available on %s", total, name)
	n.title = "Jangada: [ACTION REQUIRED] Server patches available"
	n.discordTitle = ":warning: " + n.title + " on " + name
	end := ""
	if len(updates) > 0 {
		end = "\n [Manage Server Patches](" + link + ")"
	}
	n.discord = patchSummary{head: fmt.Sprintf("**%d package updates** available for server %s\n\n**Summary:**\n", total, name), sample: "**Sample Updates:**", show: 5, critical: " **Critical packages detected** (%d packages may require restarts)"}.text(summary, updates, critical, end)
	n.slack = patchSummary{head: fmt.Sprintf("%d server patches available on '%s'!\n\n*Summary:*\n", total, name), sample: "*Sample Updates:*", show: 5, code: "`", list: true, critical: ":warning: *Critical packages detected:* %d packages may require restarts"}.text(summary, updates, critical, "\n:link: <"+link+"|Manage Server Patches>")
	n.telegram = patchSummary{head: "🔧 Jangada: " + heading + "!\n\n📊 Summary:\n", sample: "📦 Sample Updates:", show: 5, list: true, critical: "⚠️ Critical packages detected: %d packages may require restarts"}.text(summary, updates, critical, "")
	n.pushTitle = "Server patches available"
	n.push = mailText(patchSummary{head: heading + "!\n\nSummary:\n", sample: "Sample Updates:", show: 3, critical: "Critical packages detected: %d may require restarts"}.text(summary, updates, critical, ""))
	n.button("Manage Server Patches", link)
	n.mail = email("Jangada: "+heading+suffix, summary+link)
	if p["reboot_required"] == true {
		lines = append(lines, "A reboot is required to apply installed updates.")
	}
	lines[0] = "Operating System: " + system
	var facts, items, risks strings.Builder
	for _, line := range lines {
		facts.WriteString("<li>" + mailText(line) + "</li>\n")
	}
	for _, raw := range updates {
		u, _ := raw.(data)
		mark := ""
		if u["security"] == true {
			mark = " [security]"
		}
		items.WriteString("<p>" + mailText(fmt.Sprintf("Package: %s%s (%s), from version %s to %s at repository %s", store.String(u["package"]), mark, cmp.Or(store.String(u["architecture"]), "unknown"), store.String(u["current_version"]), store.String(u["new_version"]), cmp.Or(store.String(u["repository"]), "Unknown"))) + "</p>\n")
	}
	for _, raw := range critical {
		u := raw.(data)
		risks.WriteString("<li>" + mailText(store.String(u["package"])+": "+store.String(u["current_version"])+" → "+store.String(u["new_version"])) + "</li>\n")
	}
	note := "<p>No critical packages requiring container restarts detected.</p>"
	if len(critical) > 0 {
		note = "<ul>\n" + risks.String() + "</ul>"
	}
	n.mail.html = mailHTML(fmt.Sprintf(`<p>%d package updates are available for your server %s.</p>
<h2>Summary</h2>
<ul>
%s</ul>
<h2>Available Updates</h2>
%s<h2>Security Considerations</h2>
<p>Some of these updates may include important security patches. We recommend reviewing and applying these updates promptly.</p>
<h3>Critical packages that may require container/server/service restarts:</h3>
%s
<h2>Next Steps</h2>
<ol>
<li>Review the available updates</li>
<li>Plan maintenance window if critical packages are involved</li>
<li>Apply updates through the Jangada dashboard</li>
<li>Monitor services after updates are applied</li>
</ol>
<hr />
<p>You can manage server patches in your <a href="%s">Jangada Dashboard</a>.</p>`, total, mailText(name), facts.String(), items.String(), note, html.EscapeString(link)))
	return n, nil
}
