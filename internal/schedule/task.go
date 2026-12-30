package schedule

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/jangada/internal/app"
	"github.com/zontaggio/jangada/internal/env"
	"github.com/zontaggio/jangada/internal/remote"
	"github.com/zontaggio/jangada/internal/store"
)

func ContainerCommand(command string, shell bool) (string, error) {
	if shell {
		return "sh -c " + remote.Quote(command), nil
	}
	var words []string
	var word strings.Builder
	var quote byte
	started := false
	flush := func() {
		if started {
			words = append(words, remote.Quote(word.String()))
			word.Reset()
			started = false
		}
	}
	for i := 0; i < len(command); i++ {
		c := command[i]
		if quote == 0 && strings.ContainsRune(" \t\n\r\v\f", rune(c)) {
			flush()
			continue
		}
		if c == '\\' && quote != 39 && i+1 < len(command) {
			next := command[i+1]
			if quote == 0 && next == '\n' {
				i++
				continue
			}
			if quote == 0 || next == 34 || next == '\\' || next == '$' || next == 96 {
				started = true
				word.WriteByte(next)
				i++
				continue
			}
		}
		started = true
		if quote != 0 && c == quote {
			quote = 0
			continue
		}
		if quote == 0 && (c == 39 || c == 34) {
			quote = c
			continue
		}
		word.WriteByte(c)
	}
	if quote != 0 {
		return "", errors.New("The command has a quote that is not closed.")
	}
	flush()
	if len(words) == 0 {
		return "", errors.New("The command is empty.")
	}
	return strings.Join(words, " "), nil
}

var previewLabel = regexp.MustCompile("(^|,)coolify[.]pullRequestId=0*[1-9]")

func containers(a *app.App, j app.Job, s, p, t *store.Row) ([]string, error) {
	names := []string{}
	if p.T.Name == "services" {
		for _, table := range []string{"service_applications", "service_databases"} {
			for _, part := range a.DB.All(table, "service_id = ? AND status LIKE '%running%'", p.ID()) {
				names = append(names, part.Str("name")+"-"+p.UUID())
			}
		}
		return names, nil
	}
	ps := "docker ps -a --filter "
	legacy := ps + "'label=coolify.applicationId' --filter "
	format := " --format '{{json .}}'"
	out, err := remote.Run(j.Context, a.Remote, s, ps+remote.Quote("label=coolify.applicationUuid="+p.UUID())+format, legacy+remote.Quote("label=com.docker.compose.project="+p.UUID())+format, legacy+remote.Quote("name="+p.UUID())+format)
	if err != nil {
		return nil, err
	}
	best, rank := "", ""
	for _, line := range strings.Split(out, "\n") {
		var item struct{ Names, State, Labels, Status, CreatedAt string }
		if json.Unmarshal([]byte(line), &item) != nil || item.State != "running" || previewLabel.MatchString(item.Labels) {
			continue
		}
		name := strings.ReplaceAll(item.Names, "/", "")
		if name == "" || slices.Contains(names, name) {
			continue
		}
		names = append(names, name)
		if created, err := time.Parse("2006-01-02 15:04:05 -0700 MST", item.CreatedAt); err == nil {
			item.CreatedAt = created.UTC().Format(time.RFC3339)
		}
		score := "1" + item.CreatedAt
		if strings.Contains(item.Status, "(unhealthy)") || strings.Contains(item.Status, "(health: starting)") {
			score = "0" + item.CreatedAt
		}
		if score > rank {
			best, rank = name, score
		}
	}
	if best != "" && p.Str("build_pack") != "dockercompose" && !slices.Contains(names, t.Str("container")) {
		return []string{best}, nil
	}
	return names, nil
}

func execute(a *app.App, j app.Job, s, p, t *store.Row) (string, string) {
	names, err := containers(a, j, s, p, t)
	if err != nil {
		return "failed", err.Error()
	}
	if len(names) == 0 {
		return "skipped", "Skipped: the resource has no running container."
	}
	want := t.Str("container")
	if len(names) > 1 && want == "" {
		return "failed", "ScheduledTaskJob failed: More than one container exists but no container name was provided."
	}
	for _, name := range names {
		if len(names) > 1 && name != want && !strings.HasPrefix(name, want+"-"+p.UUID()) {
			continue
		}
		cmd, err := ContainerCommand(t.Str("command"), t.Null("use_shell") || t.Bool("use_shell"))
		if err != nil {
			return "failed", err.Error()
		}
		docker := "docker"
		if s.Str("user") != "" && s.Str("user") != "root" {
			docker = "sudo docker"
		}
		script := `output_file=$(mktemp); trap 'rm -f "$output_file"' EXIT; set +e; set -o pipefail; ` + docker + " exec " + remote.Quote(name) + " " + cmd + ` 2>&1 | { head -c 5242881 > "$output_file"; cat > /dev/null; }; exit_code=${PIPESTATUS[0]}; if [ "$(wc -c < "$output_file")" -gt 5242880 ]; then truncate -s 5242880 "$output_file"; printf '

[... Output truncated at 5MB limit ...]' >> "$output_file"; fi; if [ "$exit_code" -eq 0 ]; then cat "$output_file"; else cat "$output_file" >&2; fi; exit $exit_code`
		timeout := t.Int("timeout")
		if timeout <= 0 {
			timeout = 300
		}
		res, e := a.Remote.Do(j.Context, remote.Call{Server: s, Script: script, Timeout: time.Duration(timeout) * time.Second})
		if e != nil {
			return "failed", e.Error()
		}
		if res.Code != 0 {
			return "failed", remote.Failure(res).Error()
		}
		output := strings.TrimSpace(res.Stdout)
		if output == "null" {
			output = ""
		}
		return "success", output
	}
	return "failed", "ScheduledTaskJob failed: No valid container was found. Is the container name correct?"
}

func task(a *app.App, j app.Job) error {
	d := a.DB
	t := d.Find("scheduled_tasks", j.Int("id"))
	if t == nil {
		return nil
	}
	if j.Str("occurrence") != "" && !t.Bool("enabled") {
		j.Args["task_result"] = "skipped"
		return nil
	}
	p := resource(d, t)
	if p == nil {
		return nil
	}
	team, ok := a.TeamOf(d, p)
	if !ok || team != t.Int("team_id") {
		return nil
	}
	s := app.ServerOf(d, p)
	if s == nil || s.Int("team_id") != team {
		return nil
	}
	start := store.Now()
	log := d.Create("scheduled_task_executions", args{"scheduled_task_id": t.ID(), "started_at": start, "retry_count": max(0, j.Attempt-1)})
	status, message := execute(a, j, s, p, t)
	j.Args["task_result"] = status
	vars := d.All("environment_variables", "resourceable_type = ? AND resourceable_id = ?", app.Class(p.T.Name), p.ID())
	known, locked := env.New(d, p).LogSecrets(vars, true)
	message = env.RedactText(message, known, locked)
	finished := store.Now()
	d.Update(log, args{"status": status, "message": message, "finished_at": finished, "duration": math.Round(finished.Sub(start).Seconds()*100) / 100})
	a.Events.Send(app.Message{Team: team, Type: "scheduled_task_done", UUID: t.UUID()})
	if status == "skipped" {
		return nil
	}
	if status == "failed" && j.Attempt < 3 {
		return errors.New("scheduled task failed")
	}
	return d.Tx(func(db *store.DB) error {
		t = db.Find("scheduled_tasks", t.ID())
		if t == nil {
			return nil
		}
		const failure = `App\Notifications\ScheduledTask\TaskFailed`
		throttle := db.One("notification_throttles", "notifiable_type = ? AND notifiable_id = ? AND notification = ?", app.Class("scheduled_tasks"), t.ID(), failure)
		send := func(event string, disabled bool) {
			payload := args{"team": team, "event": event, "task": t.ID(), "output": message, "disabled": disabled}
			if e := db.Find("environments", p.Get("environment_id")); e != nil {
				if project := db.Find("projects", e.Get("project_id")); project != nil {
					payload["url"] = a.URL + "/project/" + project.UUID() + "/environment/" + e.UUID() + "/" + app.Snake(p.T.Name) + "/" + p.UUID() + "/tasks/" + t.UUID()
				}
			}
			a.Jobs.Enqueue(db, finished, "", "notify", payload)
		}
		if status == "success" {
			db.Update(t, args{"consecutive_failures": 0, "failing_since": nil})
			send("task_success", false)
			if throttle != nil {
				db.Delete(throttle)
				send("scheduled_job_recovered", false)
			}
			return nil
		}
		count := t.Int("consecutive_failures") + 1
		since := t.Time("failing_since")
		if since.IsZero() {
			since = finished
		}
		disabled := count >= 10 && finished.Sub(since) >= 24*time.Hour && t.Bool("enabled")
		changes := args{"consecutive_failures": count, "failing_since": since}
		if disabled {
			changes["enabled"] = false
			changes["disabled_reason"] = fmt.Sprintf("Disabled automatically after %d failed runs in a row since %s UTC.", count, since.UTC().Format(time.DateTime))
		}
		db.Update(t, changes)
		if disabled || throttle == nil || finished.Sub(throttle.Time("sent_at")) >= 24*time.Hour {
			if throttle == nil {
				db.Create("notification_throttles", args{"notifiable_type": app.Class("scheduled_tasks"), "notifiable_id": t.ID(), "notification": failure, "sent_at": finished})
			} else {
				db.Update(throttle, args{"sent_at": finished})
			}
			send("task_failed", disabled)
		}
		return nil
	})
}
