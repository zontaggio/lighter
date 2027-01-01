package database

import (
	"errors"
	"fmt"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/resource"
	"github.com/zontaggio/lighter/internal/store"
	"path/filepath"
	"strings"
)

const states = `i=0
for path in "$@"; do
    i=$((i + 1))
    if [ -L "$path" ]; then
        if [ -f "$path" ]; then state=file; else state=other; fi
    elif [ -f "$path" ]; then
        state=file
    elif [ -d "$path" ]; then
        state=directory
        if entries=$(ls -A "$path" 2>/dev/null); then
            if [ -z "$entries" ]; then state=empty-directory; fi
        fi
    elif [ -e "$path" ]; then
        state=other
    else
        state=missing
    fi
    printf "%s:%s\n" "$i" "$state"
done`

func (s *start) probe(script string, args ...string) (string, error) {
	cmd := "sh -c " + remote.Quote(script) + " sh"
	for _, arg := range args {
		cmd += " " + remote.Quote(arg)
	}
	return remote.Run(s.ctx, s.Remote, s.server, cmd)
}
func (s *start) put(v *store.Row) error {
	path := v.Str("fs_path")
	if err := resource.CheckPath(s.ctx, s.App, s.server, s.dir, path, false); err != nil {
		return err
	}
	state, err := s.probe(states, path)
	if err != nil {
		return err
	}
	if state == "1:empty-directory" {
		if _, err := remote.Run(s.ctx, s.Remote, s.server, "rmdir "+remote.Quote(path)); err != nil {
			return err
		}
		state = "1:missing"
	}
	if !strings.HasPrefix(state, "1:missing") && !strings.HasPrefix(state, "1:file") {
		return errors.New("Invalid configuration file path.")
	}
	q := remote.Quote(path)
	lines := []string{"mkdir -p " + remote.Quote(filepath.Dir(path)) + " > /dev/null 2>&1 || true", write(q, v.Str("content")), "chmod a+rx " + q}
	if !v.Blank("chmod") {
		lines = append(lines, "chmod -- "+remote.Quote(v.Str("chmod"))+" "+q)
	}
	_, err = remote.Run(s.ctx, s.Remote, s.server, lines...)
	return err
}
func (s *start) files() error {
	class, id := app.Class(s.db.T.Name), s.db.ID()
	fresh := false
	if s.ssl {
		dir := s.BasePath + "/ssl"
		ca := app.CA(s.DB, s.server.ID())
		if ca == nil {
			var err error
			ca, err = app.CreateCA(s.DB, s.server.ID())
			if err != nil {
				return err
			}
		}
		s.add("echo 'Setting up SSL for this database.'", "mkdir -p "+s.dir+"/ssl", "mkdir -p "+dir, "chown 9999:root "+dir, "chmod 700 "+dir, "find "+dir+" -mindepth 1 -maxdepth 1 -name coolify-ca.crt -type d -exec rm -rf {} +", write(dir+"/coolify-ca.crt", ca.Str("ssl_certificate")), "chmod 644 "+dir+"/coolify-ca.crt")
		mount, owner := certificateMount(s.kind)
		s.cert = mount
		if !s.DB.Exists("ssl_certificates", "resource_type = ? AND resource_id = ? AND server_id = ? AND valid_until > ?", class, id, s.server.ID(), store.Now()) {
			s.add("echo 'No SSL certificate found, generating new SSL certificate for this database.'")
			if _, err := app.CreateCertificate(s.DB, s.db, s.server, s.id, []string{"DNS:localhost", "IP:127.0.0.1"}, s.dir, s.cert, s.kind == "mongodb"); err != nil {
				return err
			}
			fresh = true
		}
		if owner != "" {
			files := s.cert + "/server.key " + s.cert + "/server.crt"
			if owner == "mongodb" {
				files = s.cert + "/server.pem"
			}
			s.after = append(s.after, "docker compose -f "+s.dir+"/docker-compose.yml run --rm --no-deps --user root --entrypoint chown "+s.id+" "+owner+":"+owner+" "+files+" < /dev/null")
		} else {
			s.after = append(s.after, "chown -R 999:999 "+s.dir+"/ssl/server.key "+s.dir+"/ssl/server.crt")
		}
	}
	var paths []string
	var content []*store.Row
	for _, v := range s.DB.All("local_file_volumes", "resource_type = ? AND resource_id = ? ORDER BY id", class, id) {
		path := v.Str("fs_path")
		ssl := strings.HasPrefix(path, s.dir+"/ssl/")
		if ssl && !s.ssl {
			continue
		}
		s.volumes = append(s.volumes, path+":"+v.Str("mount_path"))
		if v.Bool("is_host_file") || v.Bool("is_directory") || v.Null("content") || v.Str("content") == resource.Binary || v.Str("content") == resource.Large {
			continue
		}
		if ssl && fresh {
			if err := s.put(v); err != nil {
				return err
			}
		}
		paths = append(paths, path)
		content = append(content, v)
	}
	if len(paths) > 0 {
		out, err := s.probe(states, paths...)
		if err != nil {
			return err
		}
		count := 0
		for _, line := range strings.Split(out, "\n") {
			idx, state, _ := strings.Cut(line, ":")
			i := int(store.ToInt(idx)) - 1
			if i >= 0 && i < len(content) && (state == "missing" || state == "empty-directory") {
				if err := s.put(content[i]); err != nil {
					return err
				}
				count++
			}
		}
		if count == 1 {
			s.add("echo 'Writing 1 missing configuration file.'")
		} else if count > 1 {
			s.add(fmt.Sprintf("echo 'Writing %d missing configuration files.'", count))
		}
	}
	return nil
}

func certificateMount(kind string) (string, string) {
	switch kind {
	case "postgresql":
		return "/var/lib/postgresql/certs", "postgres"
	case "mysql", "mariadb":
		return "/etc/mysql/certs", "mysql"
	case "mongodb":
		return "/etc/mongo/certs", "mongodb"
	}
	return "/etc/" + kind + "/certs", ""
}
func RegenerateCertificate(a *app.App, r *store.Row) error {
	server := app.ServerOf(a.DB, r)
	if server == nil {
		return errors.New("Server not found.")
	}
	mount, _ := certificateMount(Type(r))
	return a.DB.Tx(func(d *store.DB) error {
		if app.CA(d, server.ID()) == nil {
			if _, err := app.CreateCA(d, server.ID()); err != nil {
				return err
			}
		}
		_, err := app.CreateCertificate(d, r, server, r.UUID(), []string{"DNS:localhost", "IP:127.0.0.1"}, a.BasePath+"/databases/"+r.UUID(), mount, Type(r) == "mongodb")
		return err
	})
}
