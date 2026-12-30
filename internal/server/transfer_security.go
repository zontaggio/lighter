package server

import (
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/jangada/internal/access"
	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/store"
)

const scanFields = "gate_mode on_scan_error count_medium"

func (e *exporter) security(r *store.Row, m payload) error {
	table := r.T.Name
	kind := app.Snake(table)
	if slices.Contains(access.DatabaseTables, table) {
		kind = "database"
	}
	class := app.Class(table)
	if kind == "server" || kind == "application" {
		data := payload{}
		if kind == "server" {
			if team := e.db.One("image_scan_policies", "scope_type=? AND scope_id=?", app.Class("teams"), e.team); team != nil {
				data = selected(team, scanFields)
			}
		}
		if policy := e.db.One("image_scan_policies", "scope_type=? AND scope_id=?", class, r.ID()); policy != nil {
			for k, v := range selected(policy, scanFields) {
				if v != nil {
					data[k] = v
				}
			}
		}
		if len(data) > 0 {
			data["scope_kind"] = kind
			data["scope_uuid"] = r.UUID()
			addItem(e.bundle, "image_scan_policies", data)
		}
	}
	if kind == "server" {
		for _, cert := range e.db.All("ssl_certificates", "server_id=?", r.ID()) {
			data := attributes(cert)
			if !cert.Null("resource_id") {
				ref := e.refs[cert.Str("resource_type")+":"+cert.Str("resource_id")]
				if ref == nil {
					continue
				}
				data["resource_kind"] = ref["kind"]
				data["resource_uuid"] = ref["uuid"]
				if slices.Contains(access.DatabaseTables, app.TableOf(cert.Str("resource_type"))) {
					data["resource_kind"] = strings.TrimPrefix(cert.Str("resource_type"), `App\Models\`)
				}
			}
			addItem(e.bundle, "ssl_certificates", data)
		}
		return nil
	}
	if kind != "service" {
		for _, ignore := range e.db.All("image_scan_ignores", "team_id=? AND resource_type=? AND resource_id=?", e.team, class, r.ID()) {
			data := selected(ignore, "vulnerability_id package reason expires_at")
			data["resource_kind"] = kind
			data["resource_uuid"] = r.UUID()
			addItem(e.bundle, "image_scan_ignores", data)
		}
	}
	if link := e.db.One("secret_manager_links", "resourceable_type=? AND resourceable_id=?", class, r.ID()); link != nil {
		id, err := e.dependency("integration_tokens", link.Int("integration_token_id"))
		if err != nil {
			return err
		}
		m["secret_manager_link"] = payload{"uuid": link.UUID(), "settings": link.Get("settings"), "integration_token_uuid": id}
	}
	return nil
}

func (i *importer) securityTarget(m payload) *store.Row {
	id := store.String(m["resource_uuid"])
	switch m["resource_kind"] {
	case "application", "service", "service_application", "service_database":
		return i.records[store.String(m["resource_kind"])+"s:"+id]
	}
	for _, table := range access.DatabaseTables {
		if r := i.records[table+":"+id]; r != nil && (m["resource_kind"] == "database" || m["resource_kind"] == strings.TrimPrefix(app.Class(table), `App\Models\`)) {
			return r
		}
	}
	return nil
}

var vulnerabilityID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

func (i *importer) security(b payload) {
	for _, raw := range list(b["ssl_certificates"]) {
		m := object(raw)
		cert := i.db.New("ssl_certificates", payload{"server_id": i.host.ID()})
		copyFields(cert, m, "ssl_certificate ssl_private_key configuration_dir mount_path common_name subject_alternative_names valid_until is_ca_certificate")
		if cert.Blank("common_name") {
			cert.Set("common_name", "imported")
		}
		if cert.Blank("valid_until") {
			cert.Set("valid_until", store.Now().AddDate(1, 0, 0))
		}
		if r := i.securityTarget(m); r != nil {
			cert.Fill(payload{"resource_type": app.Class(r.T.Name), "resource_id": r.ID()})
		}
		i.db.Save(cert)
	}
	for _, raw := range list(b["image_scan_policies"]) {
		m := object(raw)
		var r *store.Row
		switch m["scope_kind"] {
		case "server":
			r = i.host
		case "application":
			r = i.records["applications:"+store.String(m["scope_uuid"])]
		}
		mode, exists := m["gate_mode"]
		if !exists && m["gate_enabled"] != nil {
			switch store.String(m["gate_enabled"]) {
			case "1", "true":
				mode = "strict"
			case "0", "false":
				mode = "off"
			default:
				mode = "invalid"
			}
		}
		if r == nil {
			i.warn("Vulnerability scan rules were not imported, because their server or application is not in the bundle. Set the scan rules again.")
			continue
		}
		if !slices.Contains([]string{"", "strict", "on", "off"}, store.String(mode)) || !slices.Contains([]string{"", "block", "deploy"}, store.String(m["on_scan_error"])) || !slices.Contains([]string{"", "true", "false", "1", "0"}, store.String(m["count_medium"])) {
			owner := "application " + r.Str("name")
			if r == i.host {
				owner = "the server"
			}
			i.warn("The vulnerability scan rules of %s were not imported, because they are not valid. Set the scan rules again.", owner)
			continue
		}
		i.db.Create("image_scan_policies", payload{"scope_type": app.Class(r.T.Name), "scope_id": r.ID(), "gate_mode": mode, "on_scan_error": m["on_scan_error"], "count_medium": m["count_medium"]})
	}
	for _, raw := range list(b["image_scan_ignores"]) {
		m := object(raw)
		r := i.securityTarget(m)
		id, pkg, reason := store.String(m["vulnerability_id"]), store.String(m["package"]), store.String(m["reason"])
		wrong := id == "" && pkg == "" || id != "" && !vulnerabilityID.MatchString(id) || len(pkg) > 214 || strings.TrimSpace(reason) == "" || len(reason) > 500 || m["expires_at"] != nil && store.ParseTime(store.String(m["expires_at"])).IsZero()
		if r == nil || r.T.Name == "services" || wrong {
			label, why := id, "it is not valid"
			if label == "" {
				label = "an unknown entry"
				if pkg != "" {
					label = "package " + pkg
				}
			}
			if r == nil || r.T.Name == "services" {
				why = "its resource is not in the bundle"
			}
			i.warn("The vulnerability ignore for %s was not imported, because %s.", label, why)
			continue
		}
		if i.db.Exists("image_scan_ignores", "team_id=? AND resource_type=? AND resource_id=? AND coalesce(vulnerability_id,'')=? AND coalesce(package,'')=?", i.host.Int("team_id"), app.Class(r.T.Name), r.ID(), id, pkg) {
			continue
		}
		i.db.Create("image_scan_ignores", payload{"resource_type": app.Class(r.T.Name), "resource_id": r.ID(), "team_id": i.host.Int("team_id"), "vulnerability_id": m["vulnerability_id"], "package": m["package"], "reason": reason, "expires_at": m["expires_at"]})
	}
}

func (i *importer) secretLink(r *store.Row, m payload) error {
	link := object(m["secret_manager_link"])
	if link == nil {
		return nil
	}
	kind := strings.ToUpper(app.Snake(r.T.Name)[:1]) + app.Snake(r.T.Name)[1:]
	if slices.Contains(access.DatabaseTables, r.T.Name) {
		kind = "Database"
	}
	token := i.token(store.String(link["integration_token_uuid"]), kind+" "+r.Str("name")+": its secret manager token was not found on this instance; link the secret manager source again.")
	if token == nil {
		return nil
	}
	row := i.db.New("secret_manager_links", payload{"resourceable_type": app.Class(r.T.Name), "resourceable_id": r.ID(), "integration_token_id": token.ID(), "settings": link["settings"]})
	return i.save(row, link)
}
