package app

import "github.com/zontaggio/lighter/internal/store"

// SettingsOf returns the settings row of a server.
func SettingsOf(db *store.DB, server *store.Row) *store.Row {
	if server == nil {
		return nil
	}
	return db.One("server_settings", "server_id = ?", server.ID())
}

// Functional tells whether commands can run on the server.
func Functional(db *store.DB, server *store.Row) bool {
	s := SettingsOf(db, server)
	return s != nil && s.Bool("is_reachable") && s.Bool("is_usable") && !s.Bool("force_disabled") && server.Str("ip") != placeholderIP
}

// ServerOf returns the server that a resource, a part of a service, or a preview runs on.
func ServerOf(db *store.DB, r *store.Row) *store.Row {
	s := serverOf(db, r)
	if s == nil && r.T.Soft && !r.Null("deleted_at") {
		// Both are being deleted. The containers of the resource are still on the server.
		const any = "(deleted_at IS NULL OR deleted_at IS NOT NULL) AND id=?"
		if r.T.Name == "services" {
			return db.One("servers", any, r.Get("server_id"))
		}
		if d := Morph(db, r, "destination"); d != nil {
			return db.One("servers", any, d.Get("server_id"))
		}
	}
	return s
}

func serverOf(db *store.DB, r *store.Row) *store.Row {
	switch r.T.Name {
	case "servers":
		return r
	case "services":
		if !r.Null("server_id") {
			return db.Find("servers", r.Get("server_id"))
		}
	case "service_applications", "service_databases":
		if s := db.Find("services", r.Get("service_id")); s != nil {
			return ServerOf(db, s)
		}
		return nil
	case "application_previews":
		if a := db.Find("applications", r.Get("application_id")); a != nil {
			return ServerOf(db, a)
		}
		return nil
	}
	if d := Morph(db, r, "destination"); d != nil {
		return db.Find("servers", d.Get("server_id"))
	}
	return nil
}

func BuildOnly(settings *store.Row) bool {
	return settings.Str("server_role") == "build" || settings.Blank("server_role") && settings.Bool("is_build_server")
}
