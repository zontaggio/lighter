package database

import (
	"context"
	"crypto/rand"
	"embed"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"jangada/internal/app"
	"jangada/internal/env"
	"jangada/internal/remote"
	"jangada/internal/service"
	"jangada/internal/store"
	"jangada/internal/valid"
)

// The shell fragments are adapted from Coolify 4.7.13 DatabaseImportCommandBuilder.
// Run the same checks inside the database image, where its native clients are available.
//
//go:embed restore/*.sh
var restoreFS embed.FS

func fragment(name string) string {
	b, err := restoreFS.ReadFile("restore/" + name + ".sh")
	if err != nil {
		panic(err)
	}
	return string(b)
}

func Target(d *store.DB, r *store.Row) (string, string) {
	if r.T.Name != "service_databases" {
		return Type(r), r.UUID()
	}
	stack := d.Find("services", r.Int("service_id"))
	if stack == nil {
		return "", ""
	}
	return service.DatabaseType(r), r.Str("name") + "-" + stack.UUID()
}

func restoreScript(r *store.Row, kind, path string, j app.Job) (string, error) {
	script := "backup=" + remote.Quote(path) + "\n" + fragment("common")
	replace, all := j.Bool("replace_existing"), j.Bool("dump_all")
	switch kind {
	case "postgresql":
		if supabase.MatchString(r.Str("image")) {
			script += "export PGHOST=127.0.0.1\n"
		}
		script += strings.ReplaceAll(fragment("scan"), "'/tmp/IMPORT_PATH'", "\"$backup\"") + fragment("pg")
		switch {
		case all:
			script += fragment("pg-all")
		case replace:
			script += strings.ReplaceAll(fragment("pg-replace"), "_SUFFIX", "_"+rand.Text())
		default:
			script += fragment("pg-single")
		}
		if j.Bool("keep_owners") {
			script = strings.ReplaceAll(script, " --no-owner --no-acl", "")
		}
	case "mysql", "mariadb":
		suffix := "mysql-single"
		if all {
			suffix = "mysql-all"
			if j.Bool("restore_mysql_users") {
				suffix = "mysql-users"
			}
		}
		body := fragment("mysql") + fragment(suffix)
		if kind == "mariadb" {
			for _, name := range []string{"USER", "PASSWORD", "DATABASE", "ROOT_PASSWORD"} {
				script += ": \"$" + "{MARIADB_" + name + ":=$" + "{MYSQL_" + name + ":-}}\"\n"
			}
			body = strings.NewReplacer("MYSQL_", "MARIADB_", "mysql --", "mariadb --", "mysql -u", "mariadb -u", "mysql $client", "mariadb $client").Replace(body)
		}
		script += body
	case "mongodb":
		body := fragment("mongodb")
		if r.Has("enable_ssl") && r.Bool("enable_ssl") {
			body = strings.Replace(body, "mongorestore ", "mongorestore "+mongoTLS+" ", 1)
		}
		if replace {
			body = strings.Replace(body, "27017 ", "27017 --drop ", 1)
		}
		script += body
	case "sqlite":
		files := strings.Split(r.Str("sqlite_databases"), ",")
		name := j.Str("sqlite_database")
		if name == "" {
			base := filepath.Base(j.Str("path"))
			for _, f := range files {
				if len(f) > len(name) && (base == f || strings.HasPrefix(base, f+".") || strings.HasPrefix(base, "sqlite-backup-"+f+"-")) {
					name = f
				}
			}
			if name == "" {
				name = files[0]
			}
		}
		if name == "" || strings.ContainsAny(name, "/\\\x00") || !slices.Contains(files, name) {
			return "", errors.New("The SQLite database file is not one of the files of this database.")
		}
		script += strings.Replace(fragment("sqlite"), "'/var/lib/sqlite/DBFILE'", remote.Quote("/var/lib/sqlite/"+name), 1)
	default:
		return "", errors.New("Database imports are not supported for this database type.")
	}
	return script, nil
}

// Restore copies into a private directory so the bytes scanned are the bytes restored.
func Restore(ctx context.Context, a *app.App, r *store.Row, file string, j app.Job) (string, error) {
	server := app.ServerOf(a.DB, r)
	kind, id := Target(a.DB, r)
	if server == nil || !valid.ContainerPattern.MatchString(id) {
		return "", errors.New("The database server or container is invalid.")
	}
	dir := "/tmp/jangada-" + rand.Text()
	path := dir + "/restore"
	script, err := restoreScript(r, kind, path, j)
	if err != nil {
		return "", err
	}
	q := remote.Quote
	exec := "docker exec " + q(id) + " "
	defer remote.Try(context.WithoutCancel(ctx), a.Remote, server, exec+"rm -rf "+dir)
	copy := "cat -- " + q(file)
	magic, err := remote.Run(ctx, a.Remote, server, "head -c 6 -- "+q(file)+" | od -An -tx1 | tr -d ' \\n'")
	if err != nil {
		return "", err
	}
	if unpack := archiveDecoder(magic); unpack != "" {
		// Only the archive enters the disposable helper. No host path or Docker socket is mounted.
		copy = "docker run --rm -i --network none --cap-drop ALL --security-opt no-new-privileges --entrypoint sh " + q(a.HelperImage+":"+a.HelperVersion) + " -ec " + q(unpack) + " < " + q(file)
	}
	prepare := copy + " | docker exec -i " + q(id) + " sh -ec " + q("umask 077; mkdir "+dir+"; cat > "+path+"; test -s "+path)
	runner := a.Remote
	if x := a.DB.Find("activity_log", j.Int("activity_id")); x != nil && x.Map("properties")["type_uuid"] == r.UUID() {
		known, locked := env.New(a.DB, r).LogSecrets(a.DB.All("environment_variables", "resourceable_type=? AND resourceable_id=?", app.Class(r.T.Name), r.ID()), true)
		runner = &startOutput{Runner: a.Remote, known: known, locked: locked, progress: func(text string) {
			p := maps.Clone(x.Map("properties"))
			log := store.String(p["output"]) + text
			if len(log) > 65536 {
				log = log[len(log)-65536:]
			}
			p["output"] = log
			a.DB.Update(x, map[string]any{"properties": p})
			a.Events.Send(app.Message{Team: j.Int("team"), Type: "database_import", UUID: r.UUID()})
		}}
	}
	return remote.Run(ctx, runner, server, "bash -o pipefail -c "+q(prepare)+" && "+exec+"sh -c "+q(script))
}

// RestoreVolume refuses to merge an archive into a populated volume.
func RestoreVolume(ctx context.Context, a *app.App, server *store.Row, name, file string) error {
	if !valid.VolumeNamePattern.MatchString(name) {
		return errors.New("Invalid volume name.")
	}
	_, err := remote.Run(ctx, a.Remote, server, "docker run --rm -i --network none --mount "+remote.Quote("type=volume,src="+name+",dst=/target")+" alpine:3.22 sh -ec 'cd /target; test -z \"$(ls -A)\"; tar -xzf -' < "+remote.Quote(file))
	return err
}

func archiveDecoder(magic string) string {
	switch {
	case strings.HasPrefix(magic, "425a68"):
		return "bunzip2 -c"
	case strings.HasPrefix(magic, "fd377a585a00"):
		return "unxz -c"
	case strings.HasPrefix(magic, "504b0304"):
		return `work=$(mktemp -d)
cd "$work"
cat > input.zip
mkdir out
unzip -q input.zip -d out
test "$(find out -type f | wc -l)" -eq 1
find out -type f -exec cat {} \;`
	}
	return ""
}
