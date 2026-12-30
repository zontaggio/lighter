package deploy

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/git"
	"github.com/zontaggio/jangada/internal/store"
)

// Git's accept-new mode records previously unknown hosts. Keep the first key
// for each host and algorithm even if two deployments started concurrently.
func (d *deployment) saveHosts(raw string) {
	published := append(git.ProviderKeys(d.a.DB), git.KnownHosts(d.r.Str("git_ssh_known_hosts"))...)
	candidates := slices.DeleteFunc(git.KnownHosts(raw), func(line string) bool { return slices.Contains(published, line) })
	if len(candidates) == 0 {
		return
	}
	d.a.DB.Tx(func(db *store.DB) error {
		r := db.Find("applications", d.r.ID())
		if r == nil {
			return nil
		}
		saved := strings.TrimSpace(r.Str("git_ssh_known_hosts"))
		known := map[string]string{}
		for line := range strings.SplitSeq(saved, "\n") {
			if fields := strings.Fields(line); len(fields) >= 2 {
				known[fields[0]+" "+fields[1]] = line
			}
		}
		for _, line := range candidates {
			fields := strings.Fields(line)
			id := fields[0] + " " + fields[1]
			if previous := known[id]; previous != "" {
				if previous != line {
					appendLog(db, d.q, "Another deployment saved a different SSH host key for "+fields[0]+". Only the saved key will be accepted.", "stderr", nil, false, d.batch)
				}
				continue
			}
			saved = strings.TrimSpace(saved + "\n" + line)
			known[id] = line
			appendLog(db, d.q, "Saved the SSH host key of "+fields[0]+" ("+fields[1]+"). Later deployments accept only this key. You can see or remove it under Source.", "stdout", nil, false, d.batch)
		}
		if saved != r.Str("git_ssh_known_hosts") {
			db.Update(r, map[string]any{"git_ssh_known_hosts": saved})
		}
		return nil
	})
}

// GitHosts reads host keys from the same networks used for builds.
func GitHosts(ctx context.Context, a *app.App, r *store.Row) (string, error) {
	host := app.ServerOf(a.DB, r)
	if host == nil {
		return "", errors.New("application server not found")
	}
	return git.FetchKeys(ctx, a, r, append(buildServers(a.DB, r, host, true), host))
}

const GitHostHint = "The Git host sent a different SSH host key. Check its fingerprint with the host administrator before accepting the new key under Source."

// Only the managed Git commands can prompt a review of stored host keys.
func (d *deployment) gitCommand(cmd string, tries int) string {
	defer func() {
		if v := recover(); v != nil {
			if reason, ok := v.(abort); ok {
				msg := strings.ToLower(string(reason))
				switch {
				case strings.Contains(msg, "host key verification failed"), strings.Contains(msg, "remote host identification has changed"):
					d.log(GitHostHint, "stderr", "")
				case strings.Contains(msg, "could not resolve host"), strings.Contains(msg, "failed to connect to"), strings.Contains(msg, "ssh: connect to host"):
					d.log("The deployment helper cannot connect to the Git host. Check DNS and connectivity from the Docker network "+d.network+" on "+d.builder.Str("name")+".", "stderr", "")
				}
			}
			panic(v)
		}
	}()
	return d.execute(d.builder, cmd, false, tries)
}
