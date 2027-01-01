package server

import (
	"context"
	"errors"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/store"
	"go.yaml.in/yaml/v3"
	"slices"
	"strings"
)

const savedLogFlags = "traffic_analytics_user_accesslog_commands"

func trafficConfig(a *app.App, h *store.Row, raw string, enable bool) (string, []any, error) {
	cfg, e := doc.ParseMap(raw)
	if e != nil {
		return "", nil, e
	}
	services := cfg.Map("services")
	name := strings.ToLower(ProxyType(h))
	if services == nil || services.Map(name) == nil {
		return "", nil, errors.New("Missing proxy service.")
	}
	svc := services.Map(name)
	var remembered []any
	path := ProxyPath(a, h)
	if name == "traefik" {
		if svc.Has("command") && svc.List("command") == nil {
			return "", nil, errors.New("Traefik commands must be a YAML list.")
		}
		flags := svc.List("command")
		saved, _ := h.Map("proxy")[savedLogFlags].([]any)
		managed := true
		for _, flag := range logFlags {
			if !slices.Contains(flags, any(flag)) {
				managed = false
				break
			}
		}
		next := []any{}
		for _, v := range flags {
			flag, _ := v.(string)
			if (saved != nil || managed) && slices.Contains(logFlags, flag) {
				continue
			}
			if enable && strings.HasPrefix(strings.ToLower(strings.TrimLeft(flag, "-")), "accesslog") {
				saved = append(saved, flag)
				continue
			}
			next = append(next, v)
		}
		services.Delete("traefik-logrotate")
		if enable {
			remembered = append([]any{}, saved...)
			for _, v := range logFlags {
				next = append(next, v)
			}
			services.Set("traefik-logrotate", logRotation(path))
		} else {
			next = append(next, saved...)
		}
		svc.Set("command", next)
	} else {
		if svc.Has("volumes") && svc.List("volumes") == nil {
			return "", nil, errors.New("Caddy volumes must be a YAML list.")
		}
		mounts := []any{}
		for _, v := range svc.List("volumes") {
			target := ""
			switch m := v.(type) {
			case *doc.Map:
				target = m.Str("target")
			case string:
				parts := strings.Split(m, ":")
				target = parts[0]
				if len(parts) > 1 {
					target = parts[1]
				}
			}
			if strings.TrimRight(target, "/") != "/traffic" {
				mounts = append(mounts, v)
			}
		}
		if enable {
			mounts = append(mounts, path+":/traffic")
		}
		svc.Set("volumes", mounts)
	}
	out := doc.Dump(cfg, 12, 2)
	if strings.Contains(raw, "!reset") || strings.Contains(raw, "!override") {
		var before, after yaml.Node
		if err := yaml.Unmarshal([]byte(raw), &before); err != nil {
			return "", nil, err
		}
		if err := yaml.Unmarshal([]byte(out), &after); err != nil {
			return "", nil, err
		}
		copyMergeTags(before.Content[0], after.Content[0])
		data, err := yaml.Marshal(&after)
		return string(data), remembered, err
	}
	return out, remembered, nil
}

// Compose applies these tags when combining files. A reset on a populated
// list would discard the flags or volumes just added.
func copyMergeTags(from, to *yaml.Node) {
	if from.Kind == yaml.SequenceNode && len(from.Content) == 0 && len(to.Content) == 0 {
		*to = *from
		return
	}
	if from.Kind != to.Kind {
		return
	}
	if from.Tag == "!override" || from.Tag == "!reset" {
		if from.Kind == yaml.ScalarNode {
			*to = *from
			return
		}
		if from.Tag != "!reset" || len(to.Content) == 0 {
			to.Tag = from.Tag
		}
	}
	if from.Kind != yaml.MappingNode {
		return
	}
	byKey := make(map[string]*yaml.Node)
	for i := 0; i < len(from.Content); i += 2 {
		byKey[from.Content[i].Value] = from.Content[i+1]
	}
	for i := 0; i < len(to.Content); i += 2 {
		if old := byKey[to.Content[i].Value]; old != nil {
			copyMergeTags(old, to.Content[i+1])
		}
	}
}

func ConfigureTraffic(ctx context.Context, a *app.App, h *store.Row, values map[string]any) error {
	st := app.SettingsOf(a.DB, h)
	if Transferred(h) || !app.Functional(a.DB, h) {
		return errors.New("Validate this server first.")
	}
	old := st.Bool("is_traffic_analytics_enabled")
	st.Fill(values)
	enable := st.Bool("is_traffic_analytics_enabled")
	proxy := ProxyType(h) == "TRAEFIK" || ProxyType(h) == "CADDY"
	if enable && (!proxy || swarm(st) || app.BuildOnly(st)) {
		return errors.New("Traffic analytics needs Traefik or Caddy on a standalone server.")
	}
	if old != enable && proxy {
		before := h.Map("proxy")
		raw, e := GetProxyConfiguration(ctx, a, h, false)
		if e != nil {
			return e
		}
		updated, saved, e := trafficConfig(a, h, raw, enable)
		if e != nil {
			return e
		}
		if e = SaveProxy(ctx, a, h, updated); e != nil {
			a.DB.Update(h, payload{"proxy": before})
			return e
		}
		SetProxy(a.DB, h, payload{savedLogFlags: saved})
	}
	a.DB.Save(st)
	args := payload{"server": h.ID()}
	p := h.Map("proxy")
	if old != enable && proxy && !store.ToBool(p["force_stop"]) && !slices.Contains([]string{"exited", "stopped", "stopping", "dead"}, store.String(p["status"])) {
		a.Jobs.Push("restart_proxy", args)
	}
	if enable || st.Bool("is_sentinel_enabled") {
		a.Jobs.Push("start_sentinel", args)
	}
	return nil
}
