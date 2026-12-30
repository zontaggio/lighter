package deploy

import (
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"

	"jangada/internal/store"
)

var knownHost = regexp.MustCompile(`^[a-zA-Z0-9._:,\[\]-]+$`)

// Git's accept-new mode records previously unknown hosts. Keep the first key
// for each host and algorithm even if two deployments started concurrently.
func (d *deployment) saveHosts(raw string) {
	var candidates []string
	for line := range strings.SplitSeq(raw, "\n") {
		parts := strings.Fields(line)
		if len(parts) != 3 || !knownHost.MatchString(parts[0]) {
			continue
		}
		switch parts[0] {
		case "github.com,ssh.github.com,[ssh.github.com]:443", "gitlab.com,[altssh.gitlab.com]:443", "bitbucket.org,[altssh.bitbucket.org]:443":
			continue
		}
		if _, _, key, _, _, err := ssh.ParseKnownHosts([]byte(line)); err == nil && key.Type() == parts[1] {
			candidates = append(candidates, strings.Join(parts, " "))
		}
	}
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
