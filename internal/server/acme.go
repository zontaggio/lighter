package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

type ProxyCertificate struct {
	ID, Resolver, Domain, Expires string
	SANs                          []string
	Unused                        bool // no route and no resource of the server names it
}

var backupName = regexp.MustCompile(`^acme\.json\.backup-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)

func acmeCommand(h *store.Row, script string) string {
	cmd := "sh -c " + remote.Quote(script)
	if h.Str("user") != "" && h.Str("user") != "root" {
		cmd = "sudo " + cmd
	}
	return cmd
}

var errMissingACME = errors.New("The Traefik certificate store does not exist yet.")

func readACME(ctx context.Context, a *app.App, h *store.Row, name string) ([]byte, error) {
	if !app.Functional(a.DB, h) || Transferred(h) || ProxyType(h) != "TRAEFIK" || name != "acme.json" && !backupName.MatchString(name) {
		return nil, errors.New("Invalid ACME file or unavailable proxy.")
	}
	path := remote.Quote(strings.TrimRight(ProxyPath(a, h), "/") + "/" + name)
	raw, err := remote.RunRaw(ctx, a.Remote, h, acmeCommand(h, "if test ! -e "+path+"; then echo missing; exit; fi; test -f "+path+" && test ! -L "+path+" && head -c 10485761 "+path+" | base64"))
	if err != nil {
		return nil, errors.New("Could not read the Traefik certificate store.")
	}
	if raw == "missing" {
		return nil, errMissingACME
	}
	data, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(data) > 10<<20 || !json.Valid(data) {
		return nil, errors.New("Invalid or oversized Traefik certificate store.")
	}
	return data, nil
}

// editACME never exposes certificate keys. Retain unknown resolver fields and
// untouched certificates as raw JSON, including account data used on renewal.
func editACME(raw []byte, remove ...string) ([]ProxyCertificate, []byte, error) {
	var resolvers map[string]json.RawMessage
	if json.Unmarshal(raw, &resolvers) != nil || resolvers == nil {
		return nil, nil, errors.New("Invalid ACME data.")
	}
	var certs []ProxyCertificate
	found := map[string]bool{}
	for resolver, content := range resolvers {
		var data map[string]json.RawMessage
		if json.Unmarshal(content, &data) != nil || data["Certificates"] == nil {
			continue
		}
		var entries []json.RawMessage
		if json.Unmarshal(data["Certificates"], &entries) != nil {
			return nil, nil, errors.New("Invalid ACME certificates.")
		}
		keep := []json.RawMessage{}
		for _, entry := range entries {
			var v struct {
				Domain struct {
					Main string
					Sans []string
				}
				Certificate string
			}
			if json.Unmarshal(entry, &v) != nil || v.Domain.Main == "" {
				keep = append(keep, entry)
				continue
			}
			var compact bytes.Buffer
			json.Compact(&compact, entry)
			id := fmt.Sprintf("%x", sha256.Sum256([]byte(resolver+"\x00"+compact.String())))
			if slices.Contains(remove, id) {
				found[id] = true
				continue
			}
			keep = append(keep, entry)
			cert := ProxyCertificate{ID: id, Resolver: resolver, Domain: v.Domain.Main, SANs: v.Domain.Sans}
			if pemBytes, err := base64.StdEncoding.DecodeString(v.Certificate); err == nil {
				block, _ := pem.Decode(pemBytes)
				if block != nil {
					if leaf, err := x509.ParseCertificate(block.Bytes); err == nil {
						cert.Expires = leaf.NotAfter.UTC().Format(time.DateOnly)
					}
				}
			}
			certs = append(certs, cert)
		}
		if len(keep) != len(entries) {
			data["Certificates"], _ = json.Marshal(keep)
			resolvers[resolver], _ = json.Marshal(data)
		}
	}
	sort.Slice(certs, func(i, j int) bool { return certs[i].Domain < certs[j].Domain })
	if len(remove) == 0 {
		return certs, raw, nil
	}
	if len(found) != len(remove) {
		return nil, nil, errors.New("The certificate has changed or was already removed.")
	}
	updated, err := json.Marshal(resolvers)
	return certs, updated, err
}

type ACMEBackup struct {
	Name, Created string
	Size          int64
}

func acmeBackups(ctx context.Context, a *app.App, h *store.Row) []ACMEBackup {
	if !app.Functional(a.DB, h) || Transferred(h) || ProxyType(h) != "TRAEFIK" {
		return nil
	}
	script := `cd ` + remote.Quote(ProxyPath(a, h)) + ` && ls -1r acme.json.backup-* 2>/dev/null | while IFS= read -r f; do
 if test -f "$f" && test ! -L "$f"; then stat -c '%n %s' -- "$f"; fi
done`
	output, _ := remote.RunRaw(ctx, a.Remote, h, acmeCommand(h, script))
	var backups []ACMEBackup
	for _, line := range strings.Split(output, "\n") {
		name, size, _ := strings.Cut(line, " ")
		if backupName.MatchString(name) {
			at, err := time.Parse("20060102T150405Z", strings.TrimPrefix(name, "acme.json.backup-")[:16])
			if err == nil {
				backups = append(backups, ACMEBackup{name, at.Format("2006-01-02 15:04:05 UTC"), store.ToInt(size)})
			}
		}
	}
	return backups
}

func ProxyCertificates(ctx context.Context, a *app.App, h *store.Row) ([]ProxyCertificate, []ACMEBackup, error) {
	raw, err := readACME(ctx, a, h, "acme.json")
	var certs []ProxyCertificate
	if err == nil {
		certs, _, err = editACME(raw)
		if hosts, ok := routedHosts(ctx, a, h); ok {
			for i := range certs {
				certs[i].Unused = !certs[i].covers(hosts)
			}
		}
	}
	return certs, acmeBackups(ctx, a, h), err
}

var hostPattern = regexp.MustCompile(`(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}`)

func hostnames(text string) map[string]bool {
	hosts := map[string]bool{}
	for _, host := range hostPattern.FindAllString(strings.ToLower(text), -1) {
		hosts[host] = true
	}
	return hosts
}

// routedHosts finds the names in the labels of containers, in the proxy files, and in the domains of the resources: a
// stopped resource has no container.
func routedHosts(ctx context.Context, a *app.App, h *store.Row) (map[string]bool, bool) {
	dir := remote.Quote(strings.TrimRight(ProxyPath(a, h), "/"))
	text, err := remote.RunRaw(ctx, a.Remote, h, acmeCommand(h, `docker ps -aq --filter label=traefik.enable=true | xargs -r docker inspect --format '{{json .Config.Labels}}' 2>/dev/null
docker service ls -q 2>/dev/null | xargs -r docker service inspect --format '{{json .Spec.Labels}}' 2>/dev/null
cat `+dir+`/docker-compose.yml `+dir+`/dynamic/*.yaml `+dir+`/dynamic/*.yml 2>/dev/null
true`))
	if err != nil {
		return nil, false
	}
	add := func(values ...string) { text += "\n" + strings.Join(values, "\n") }
	for _, r := range Resources(a.DB, h, "applications") {
		labels, _ := base64.StdEncoding.DecodeString(r.Str("custom_labels"))
		add(r.Str("fqdn"), r.Str("docker_compose_domains"), string(labels))
		for _, p := range a.DB.All("application_previews", "application_id=?", r.ID()) {
			add(p.Str("fqdn"), p.Str("docker_compose_domains"))
		}
	}
	for _, r := range Resources(a.DB, h, "services") {
		for _, part := range a.DB.All("service_applications", "service_id=?", r.ID()) {
			add(part.Str("fqdn"))
		}
	}
	if h.ID() == 0 {
		add(a.Settings().Str("fqdn"))
	}
	return hostnames(text), true
}

func (c ProxyCertificate) covers(hosts map[string]bool) bool {
	return slices.ContainsFunc(append([]string{c.Domain}, c.SANs...), func(name string) bool {
		name = strings.ToLower(name)
		if hosts[name] {
			return true
		}
		// A wildcard covers exactly one label.
		if suffix, ok := strings.CutPrefix(name, "*"); ok {
			for host := range hosts {
				if label, ok := strings.CutSuffix(host, suffix); ok && label != "" && !strings.Contains(label, ".") {
					return true
				}
			}
		}
		return false
	})
}

// UpdateACME returns the certificates that it removed.
func UpdateACME(ctx context.Context, a *app.App, h *store.Row, operation, id string) ([]ProxyCertificate, error) {
	if operation == "restore" || operation == "forget" {
		if !backupName.MatchString(id) || !slices.ContainsFunc(acmeBackups(ctx, a, h), func(b ACMEBackup) bool { return b.Name == id }) {
			return nil, errors.New("Invalid backup name.")
		}
	}
	original, err := readACME(ctx, a, h, "acme.json")
	if err != nil && operation != "forget" && !(operation == "restore" && errors.Is(err, errMissingACME)) {
		return nil, err
	}
	var removed []ProxyCertificate
	dir := remote.Quote(ProxyPath(a, h))
	var updated []byte
	switch operation {
	case "delete":
		if id == "" {
			return nil, errors.New("Choose a certificate.")
		}
		removed, updated, err = editACME(original, id)
		removed = slices.DeleteFunc(removed, func(c ProxyCertificate) bool { return c.ID != id })
	case "delete-unused":
		var hosts map[string]bool
		var readable bool
		if hosts, readable = routedHosts(ctx, a, h); !readable {
			return nil, errors.New("Could not read the routes of the proxy.")
		}
		if removed, _, err = editACME(original); err != nil {
			return nil, err
		}
		removed = slices.DeleteFunc(removed, func(c ProxyCertificate) bool { return c.covers(hosts) })
		if len(removed) == 0 {
			return nil, nil
		}
		ids := make([]string, len(removed))
		for i, c := range removed {
			ids[i] = c.ID
		}
		_, updated, err = editACME(original, ids...)
	case "restore":
		updated, err = readACME(ctx, a, h, id)
		if err == nil {
			_, _, err = editACME(updated)
		}
	case "forget":
		_, err = remote.RunRaw(ctx, a.Remote, h, acmeCommand(h, "cd "+dir+" && rm -- "+remote.Quote(id)))
		return nil, err
	default:
		return nil, errors.New("Unknown certificate action.")
	}
	if err != nil {
		return nil, err
	}
	var nonce [4]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	backup := fmt.Sprintf("acme.json.backup-%s-%x", store.Now().UTC().Format("20060102T150405Z"), nonce)
	script := fmt.Sprintf(`set -eu
cd %s
umask 077
tmp=$(mktemp .acme.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cat > "$tmp"
test ! -L acme.json
if test %t = true; then
 ln "$tmp" acme.json
 exit
fi
test "$(sha256sum acme.json | cut -d' ' -f1)" = %x
backup=$(mktemp .backup.XXXXXX)
trap 'rm -f "$tmp" "$backup"' EXIT
cat acme.json > "$backup"
ln "$backup" %s
mv "$tmp" acme.json
ls -1r acme.json.backup-* | grep -E '%s' | tail -n +11 | while IFS= read -r old; do rm -f -- "$old"; done`, dir, original == nil, sha256.Sum256(original), backup, backupName.String())
	if remote.Input(ctx, a.Remote, h, acmeCommand(h, script), string(updated)) != nil {
		return nil, errors.New("The ACME file changed or could not be saved. Refresh and try again.")
	}
	SetProxy(a.DB, h, payload{"certificates_restart_required": true})
	return removed, nil
}
