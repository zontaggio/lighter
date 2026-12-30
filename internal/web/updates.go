package web

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/zontaggio/jangada/internal/api"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/schedule"
	"github.com/zontaggio/jangada/internal/store"
	"github.com/zontaggio/jangada/internal/valid"
)

func (s *Server) updatePages() {
	s.page("/settings/updates", s.updatesPage)
	s.page("/changelog", func(c *api.Ctx) *Page {
		return &Page{Title: "What’s new", Note: "Installed version " + app.Version, Body: []any{s.releaseNotes(c, false)}}
	})
	s.api.UI("POST /changelog/read", api.Ready, func(c *api.Ctx) (int, any) {
		tag := c.Str("tag")
		found := false
		for _, entry := range s.releases() {
			if tag == entry.Tag || c.Bool("all", false) {
				c.DB.Exec("INSERT OR IGNORE INTO user_changelog_reads(user_id,release_tag,read_at) VALUES(?,?,?)", c.Actor.User.ID(), entry.Tag, store.Now())
				found = true
			}
		}
		if !found {
			c.Fail(404, "Release not found.")
		}
		return 200, body{}
	})
	s.api.UI("PATCH /settings/updates", api.Ready, s.saveUpdates)
	for action, kind := range map[string]string{"check": "check_for_updates", "upgrade": "update_coolify", "changelog": "pull_changelog"} {
		s.api.UI("POST /settings/updates/"+action, api.Ready, func(c *api.Ctx) (int, any) {
			needInstanceAdmin(c)
			if action == "changelog" && s.ChangelogURL == "" || action != "changelog" && s.VersionsURL == "" || action == "upgrade" && s.UpdateURL == "" {
				c.Fail(422, "No release server configured.")
			}
			if action == "check" {
				if err := s.Jobs.RunStep(c.R.Context(), kind, body{"manual": true}); err != nil {
					c.Fail(422, "Could not check for updates. Try again later.")
				}
				c.Audit("ui.instance."+kind, body{"team_id": nil})
				if s.Settings().Bool("new_version_available") {
					return 200, body{"toast": "New version available!"}
				}
				return 200, body{"toast": "No new version available."}
			}
			if action == "upgrade" {
				c.NeedPassword()
			}
			s.Jobs.PushOnce("manual:"+kind, kind, body{"manual": true})
			if action == "upgrade" {
				c.Audit("ui.instance.upgrade_started", body{"team_id": nil, "resource": "instance", "from_version": app.Version, "to_version": schedule.TargetVersion(s.App)})
			} else {
				c.Audit("ui.instance."+kind, body{"team_id": nil})
			}
			return 200, body{"toast": "Request queued."}
		})
	}
}
func (s *Server) updatesPage(c *api.Ctx) *Page {
	if !c.Actor.InstanceAdmin() {
		return goTo("/")
	}
	p := s.settingsTabs(c, &Page{Title: "Updates", Note: "Installed version " + app.Version, Live: true})
	latest := schedule.CachedVersion(s.App)
	r := s.DB.Find("instance_settings", 0)
	if r.Str("update_channel") != "custom" {
		p.Body = append(p.Body, Text("Latest version "+latest))
	}
	if r.Bool("new_version_available") {
		p.Body = append(p.Body, Alert{Kind: "warn", Text: "A new version is available."})
	}
	if u := schedule.UpgradeStatus(s.DataDir, app.Version, r.Str("auto_update_target_version")); u.Status != "" {
		p.Body = append(p.Body, Text(u.Message))
	} else if r.Str("auto_update_target_version") != "" {
		if r.Str("auto_update_target_version") == app.Version {
			p.Body = append(p.Body, Text("Upgrade complete. Running version "+app.Version))
		} else {
			p.Body = append(p.Body, Text("Update requested for "+r.Str("auto_update_target_version")+" at "+r.Str("auto_update_started_at")))
		}
	}
	if s.VersionsURL == "" {
		p.Body = append(p.Body, Text("Update checks are disabled until a release server is configured."))
	} else {
		p.Actions = append(p.Actions, Button{Label: "Check for updates", Action: "POST /ui/settings/updates/check"})
		if s.UpdateURL != "" && (r.Bool("new_version_available") || r.Str("update_channel") == "custom" && r.Str("update_custom_tag") != "") {
			p.Actions = append(p.Actions, Button{Label: "Upgrade", Action: "POST /ui/settings/updates/upgrade", Confirm: &Confirm{Title: "Upgrade this instance?", Password: true}})
		}
	}
	channel := Field{Name: "update_channel", Label: "Release channel", Type: "select", Value: r.Str("update_channel")}
	for _, v := range []string{"stable", "preview", "nightly", "custom"} {
		channel.Options = append(channel.Options, Option{Value: v, Label: settingLabel(v)})
	}
	p.Body = append(p.Body, Form{Action: "PATCH /ui/settings/updates", Submit: "Save", Done: "Update settings saved.", Fields: []any{
		channel, Field{Name: "docker_registry_url", Label: "Docker registry", Type: "select", Value: r.Str("docker_registry_url"), Options: []Option{{Label: "Docker Hub", Value: "docker.io"}, {Label: "GitHub Container Registry", Value: "ghcr.io"}}}, Field{Name: "update_custom_tag", Label: "Custom tag", Value: r.Str("update_custom_tag"), When: "update_channel=custom"},
		Field{Name: "update_check_frequency", Label: "Check schedule", Value: r.Str("update_check_frequency")},
		Field{Name: "is_auto_update_enabled", Label: "Automatic updates", Type: "check", Value: r.Bool("is_auto_update_enabled")},
		Field{Name: "auto_update_frequency", Label: "Update schedule", Value: r.Str("auto_update_frequency")},
	}})
	p.Body = append(p.Body, s.releaseNotes(c, true))
	return p
}

type releaseEntry struct {
	Tag            string `json:"tag_name"`
	Title, Content string
}

func (s *Server) releases() []releaseEntry {
	var all []releaseEntry
	files, _ := filepath.Glob(filepath.Join(s.DataDir, "changelogs", "????-??.json"))
	slices.Reverse(files)
	for _, file := range files {
		raw, err := os.ReadFile(file)
		var month struct {
			Entries []releaseEntry
		}
		if err != nil || json.Unmarshal(raw, &month) != nil {
			continue
		}
		for _, entry := range month.Entries {
			if entry.Tag != "" {
				all = append(all, entry)
			}
		}
	}
	return all
}

func (s *Server) releaseNotes(c *api.Ctx, admin bool) Section {
	section := Section{Title: "Changelog"}
	read := map[string]bool{}
	for _, r := range c.DB.All("user_changelog_reads", "user_id=?", c.Actor.User.ID()) {
		read[r.Str("release_tag")] = true
	}
	var unread, seen []any
	for _, entry := range s.releases() {
		fold := Fold{Label: entry.Title, Fields: []any{Text(entry.Content)}}
		if read[entry.Tag] {
			seen = append(seen, fold)
			continue
		}
		fold.Fields = append(fold.Fields, Button{Label: "Mark as read", Action: "POST /ui/changelog/read", Body: body{"tag": entry.Tag}})
		unread = append(unread, fold)
	}
	if len(unread) > 0 {
		section.Note = Text(fmt.Sprintf("%d unread", len(unread)))
		section.Body = append(section.Body, Button{Label: "Mark all as read", Action: "POST /ui/changelog/read", Body: body{"all": true}})
	}
	section.Body = append(section.Body, unread...)
	section.Body = append(section.Body, seen...)
	if len(section.Body) == 0 {
		section.Body = []any{Text("No release notes available.")}
	}
	if admin && s.ChangelogURL != "" {
		section.Body = append(section.Body, Button{Label: "Fetch release notes", Action: "POST /ui/settings/updates/changelog"})
	}
	return section
}

var validTag = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

func (s *Server) saveUpdates(c *api.Ctx) (int, any) {
	needInstanceAdmin(c)
	freq := []any{"required", "string", valid.Func(func(v any) []string {
		if _, err := schedule.Parse(store.String(v)); err != nil {
			return []string{"Invalid schedule."}
		}
		return nil
	})}
	changes := checkSent(c, valid.Rules{"docker_registry_url": {"required", "string", "in:docker.io,ghcr.io"}, "update_channel": {"required", "string", "in:stable,preview,nightly,custom"}, "update_custom_tag": {"nullable", "string", "max:128"}, "is_auto_update_enabled": {"boolean"}, "update_check_frequency": freq, "auto_update_frequency": freq})
	r := s.DB.Find("instance_settings", 0)
	schedule.SwitchChannel(r, changes)
	r.Fill(changes)
	if tag := r.Str("update_custom_tag"); (r.Str("update_channel") == "custom" || tag != "") && !validTag.MatchString(tag) {
		panic(app.Invalid("update_custom_tag", "Enter a valid image tag."))
	}
	s.saveInstance(c, "updates", changes)
	return 200, body{}
}
