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
	"sort"
	"strings"
	"time"

	"jangada/internal/app"
	"jangada/internal/remote"
	"jangada/internal/store"
)

type ProxyCertificate struct {
	ID, Resolver, Domain, Expires string
	SANs                          []string
}

var backupName = regexp.MustCompile(`^acme\.json\.backup-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)

func readACME(ctx context.Context, a *app.App, h *store.Row, name string) ([]byte, error) {
	if !app.Functional(a.DB, h) || Transferred(h) || ProxyType(h) != "TRAEFIK" || name != "acme.json" && !backupName.MatchString(name) {
		return nil, errors.New("Invalid ACME file or unavailable proxy.")
	}
	path := remote.Quote(strings.TrimRight(ProxyPath(a, h), "/") + "/" + name)
	raw, err := remote.Run(ctx, a.Remote, h, "test -f "+path+" && test ! -L "+path+" && head -c 10485761 "+path+" | base64")
	if err != nil {
		return nil, errors.New("Could not read the Traefik certificate store.")
	}
	data, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(data) > 10<<20 || !json.Valid(data) {
		return nil, errors.New("Invalid or oversized Traefik certificate store.")
	}
	return data, nil
}

// editACME never exposes certificate keys. Retain unknown resolver fields and
// untouched certificates as raw JSON, including account data used on renewal.
func editACME(raw []byte, remove string) ([]ProxyCertificate, []byte, error) {
	var resolvers map[string]json.RawMessage
	if json.Unmarshal(raw, &resolvers) != nil || resolvers == nil {
		return nil, nil, errors.New("Invalid ACME data.")
	}
	var certs []ProxyCertificate
	found := false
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
			if id == remove {
				found = true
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
	if remove == "" {
		return certs, raw, nil
	}
	if !found {
		return nil, nil, errors.New("The certificate has changed or was already removed.")
	}
	updated, err := json.Marshal(resolvers)
	return certs, updated, err
}

func ProxyCertificates(ctx context.Context, a *app.App, h *store.Row) ([]ProxyCertificate, []string, error) {
	raw, err := readACME(ctx, a, h, "acme.json")
	var certs []ProxyCertificate
	if err == nil {
		certs, _, err = editACME(raw, "")
	}
	var backups []string
	if app.Functional(a.DB, h) && !Transferred(h) && ProxyType(h) == "TRAEFIK" {
		output := remote.Try(ctx, a.Remote, h, "cd "+remote.Quote(ProxyPath(a, h))+" && ls -1r acme.json.backup-* 2>/dev/null | head -100")
		for _, file := range strings.Fields(output) {
			if backupName.MatchString(file) {
				backups = append(backups, file)
			}
		}
	}
	return certs, backups, err
}

func UpdateACME(ctx context.Context, a *app.App, h *store.Row, operation, id string) error {
	original, err := readACME(ctx, a, h, "acme.json")
	if err != nil {
		return err
	}
	dir := remote.Quote(ProxyPath(a, h))
	var updated []byte
	switch operation {
	case "delete":
		if id == "" {
			return errors.New("Choose a certificate.")
		}
		_, updated, err = editACME(original, id)
	case "restore":
		if !backupName.MatchString(id) {
			return errors.New("Invalid backup name.")
		}
		updated, err = readACME(ctx, a, h, id)
		if err == nil {
			_, _, err = editACME(updated, "")
		}
	case "forget":
		if !backupName.MatchString(id) {
			return errors.New("Invalid backup name.")
		}
		_, err = remote.Run(ctx, a.Remote, h, "cd "+dir+" && rm -- "+remote.Quote(id))
		return err
	default:
		return errors.New("Unknown certificate action.")
	}
	if err != nil {
		return err
	}
	var nonce [4]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	backup := fmt.Sprintf("acme.json.backup-%s-%x", store.Now().UTC().Format("20060102T150405Z"), nonce)
	script := fmt.Sprintf(`set -eu
cd %s
umask 077
tmp=$(mktemp .acme.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cat > "$tmp"
test ! -L acme.json
test "$(sha256sum acme.json | cut -d' ' -f1)" = %x
backup=$(mktemp .backup.XXXXXX)
trap 'rm -f "$tmp" "$backup"' EXIT
cat acme.json > "$backup"
ln "$backup" %s
mv "$tmp" acme.json`, dir, sha256.Sum256(original), backup)
	if remote.Input(ctx, a.Remote, h, "sh -c "+remote.Quote(script), string(updated)) != nil {
		return errors.New("The ACME file changed or could not be saved. Refresh and try again.")
	}
	SetProxy(a.DB, h, payload{"certificates_restart_required": true})
	return nil
}
