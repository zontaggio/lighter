package database

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/remote"
)

// A backup goes to a real SFTP, FTPS, and WebDAV server, comes back unchanged, and is deleted.
// SLOT=5 bench/baseline/run.sh up; JANGADA_BASELINE_SLOT=5 go test ./internal/database -run TestLiveStorages
func TestLiveStorages(t *testing.T) {
	slot := os.Getenv("JANGADA_BASELINE_SLOT")
	if len(slot) != 1 || slot[0] < '1' || slot[0] > '9' {
		t.Skip("requires a disposable baseline slot")
	}
	vsftpd := "apk add --no-cache vsftpd >/dev/null; adduser -D example; echo \"example:$PASS\" | chpasswd; exec vsftpd /etc/vsftpd/vsftpd.conf -olisten_port=9000 -owrite_enable=YES" +
		" -olocal_enable=YES -oanonymous_enable=NO -ossl_enable=YES -orequire_ssl_reuse=NO -orsa_cert_file=/tls/cert.pem -orsa_private_key_file=/tls/key.pem -oseccomp_sandbox=NO -obackground=NO"
	for kind, serve := range map[string]string{
		"sftp":   "exec rclone serve sftp /objects --addr :9000 --user example --pass $PASS",
		"ftps":   vsftpd,
		"webdav": "exec rclone serve webdav /objects --addr :9000 --baseurl '/dav/my files' --user example --pass $PASS",
	} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			a, r, _ := fixture(t, "standalone_postgresqls", map[string]any{"postgres_password": "example"})
			a.Remote = baselineHost{a.Remote, "coolify-baseline" + slot + "-host-1"}
			server := app.ServerOf(a.DB, r)
			dir, name, password := "/tmp/storage-"+r.UUID(), "storage-"+r.UUID(), app.Secret(24)
			run := func(cmd string) string {
				t.Helper()
				out, err := remote.Run(ctx, a.Remote, server, cmd)
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			defer remote.Try(context.Background(), a.Remote, server, "docker rm -fv "+name+"; rm -rf "+dir)
			run("mkdir -p " + dir + " && cd " + dir + " && apk add --no-cache openssl >/dev/null && openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=storage -keyout key.pem -out cert.pem 2>/dev/null && head -c 3000000 /dev/urandom > 'a b.dmp'")
			run("docker run -d --init --name " + name + " -e PASS=" + password + " --tmpfs /objects -v " + dir + ":/tls:ro --entrypoint sh docker.io" + rcloneImage + " -c " + remote.Quote(serve))
			address := run("docker inspect --format '{{.NetworkSettings.Networks.bridge.IPAddress}}' "+name) + ":9000"
			run("for i in $(seq 50); do nc -z " + strings.Replace(address, ":", " ", 1) + " && exit 0; sleep 0.2; done; exit 1")
			a.UpdateSettings(map[string]any{"webhook_allowed_internal_hosts": []any{strings.TrimSuffix(address, ":9000")}})
			endpoint := map[string]string{"sftp": "sftp://" + address + "/backups", "ftps": "ftps://" + address + "/backups", "webdav": "http://" + address + "/dav/my%20files"}[kind]
			s := a.DB.Create("s3_storages", map[string]any{"name": "Remote", "type": kind, "endpoint": endpoint, "team_id": 0, "key": "example", "secret": password, "skip_tls_verification": true})
			if kind == "sftp" {
				key, err := scanHostKey(ctx, a, server, s)
				if err != nil {
					t.Fatal(err)
				}
				a.DB.Update(s, map[string]any{"sftp_host_key": key})
			}
			const object = "/data/backups/a b.dmp"
			move := func(op, local string) {
				t.Helper()
				if err := transfer(ctx, a, server, s, op, local, object); err != nil {
					t.Fatal(op, err, remote.Try(ctx, a.Remote, server, "docker logs "+name+" 2>&1 | tail -5"))
				}
			}
			move("upload", dir+"/a b.dmp")
			if size := ObjectSize(ctx, a, server, s, object); size != 3000000 {
				t.Fatal("size", size)
			}
			run("mkdir " + dir + "/back")
			move("download", dir+"/back/a b.dmp")
			run("cd " + dir + " && cmp 'a b.dmp' 'back/a b.dmp'")
			b := a.DB.Create("scheduled_database_backups", map[string]any{"team_id": 0, "frequency": "daily", "database_type": app.Class("standalone_postgresqls"), "database_id": r.ID(), "save_s3": true, "s3_storage_id": s.ID()})
			x := a.DB.Create(executionTable(b), map[string]any{"scheduled_database_backup_id": b.ID(), "filename": object, "status": "success", "s3_uploaded": true})
			a.DB.Create(replicaTable(b), map[string]any{"execution_id": x.ID(), "s3_storage_id": s.ID(), "s3_uploaded": true})
			var out bytes.Buffer
			if sent, err := StreamReplica(ctx, a, server, b, x, func(int64) {}, &out); !sent || err != nil || out.Len() != 3000000 {
				t.Fatal("stream", sent, err, out.Len())
			}
			move("delete", "")
			if size := ObjectSize(ctx, a, server, s, object); size != -1 {
				t.Fatal("still there", size)
			}
			s.Set("secret", "wrong")
			if transfer(ctx, a, server, s, "upload", dir+"/a b.dmp", object) == nil {
				t.Fatal("accepted a wrong password")
			}
		})
	}
}
