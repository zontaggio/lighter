package deploy

import (
	"context"
	"errors"
	"slices"
	"strings"

	"jangada/internal/app"
	"jangada/internal/git"
	"jangada/internal/store"
)

// Git's accept-new mode records previously unknown hosts. Keep the first key
// for each host and algorithm even if two deployments started concurrently.
func (d *deployment) saveHosts(raw string) {
	published := git.ProviderKeys(d.a.DB)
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
		known := map[string]bool{}
		for line := range strings.SplitSeq(saved, "\n") {
			if fields := strings.Fields(line); len(fields) >= 2 {
				known[fields[0]+" "+fields[1]] = true
			}
		}
		for _, line := range candidates {
			fields := strings.Fields(line)
			id := fields[0] + " " + fields[1]
			if known[id] {
				continue
			}
			saved = strings.TrimSpace(saved + "\n" + line)
			known[id] = true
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
