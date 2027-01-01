package server

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

var drainSection = regexp.MustCompile(`^\[\s*([A-Za-z_]+)\s*\]$`)
var drainKey = regexp.MustCompile(`^[a-z_][a-z0-9_.-]*$`)
var drainPlugin = regexp.MustCompile(`^[a-z0-9_]+$`)
var drainSpace = regexp.MustCompile(`[\s\x00-\x1f\x7f]+`)

func FluentBitError(raw string, parsers bool) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	sections := []string{"SERVICE", "INPUT", "FILTER", "OUTPUT", "PARSER", "MULTILINE_PARSER"}
	if parsers {
		sections = sections[4:]
	}
	section := ""
	forward := false
	raw = strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
	for i, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		prefix := fmt.Sprintf("line %d ", i+1)
		key := strings.ToLower(strings.Fields(line)[0])
		if line[0] == '@' {
			if parsers || key != "@set" {
				return prefix + "uses the " + key + " directive."
			}
			continue
		}
		if line[0] == '[' {
			match := drainSection.FindStringSubmatch(line)
			if match == nil {
				return prefix + "is not a valid section header."
			}
			section = strings.ToUpper(match[1])
			if !slices.Contains(sections, section) {
				return prefix + "uses the [" + section + "] section. Allowed sections: " + strings.Join(sections, ", ") + "."
			}
			continue
		}
		if section == "" {
			return prefix + "is outside a section."
		}
		if !drainKey.MatchString(key) {
			return prefix + "has an invalid key."
		}
		if key == "plugins_file" {
			return prefix + "uses the plugins_file key."
		}
		if key == "name" && (section == "INPUT" || section == "FILTER" || section == "OUTPUT") {
			plugin, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(line[len(key):])), "://")
			if !drainPlugin.MatchString(plugin) {
				return prefix + "must name a plugin literally."
			}
			if slices.Contains([]string{"lua", "wasm", "exec", "exec_wasi", "file"}, plugin) {
				return prefix + "uses the " + plugin + " plugin."
			}
			forward = forward || section == "INPUT" && plugin == "forward"
		}
	}
	if !parsers && !forward {
		return `it has no [INPUT] section with "Name forward". Containers send their logs to this input on port 24224.`
	}
	return ""
}
func DrainType(st *store.Row) string {
	for _, name := range []string{"newrelic", "axiom", "custom", "cloudwatch"} {
		if st.Bool("is_logdrain_" + name + "_enabled") {
			return name
		}
	}
	return ""
}
func syncDrain(ctx context.Context, a *app.App, h *store.Row) error {
	return ApplyDrain(ctx, a, h, app.SettingsOf(a.DB, h))
}

// ApplyDrain accepts proposed settings so a failed start never commits an enabled toggle.
func ApplyDrain(ctx context.Context, a *app.App, h, st *store.Row) error {
	if !app.Functional(a.DB, h) || Transferred(h) {
		return nil
	}
	config, parsers, env := "", drainParsers, ""
	switch DrainType(st) {
	case "cloudwatch", "":
		_, err := remote.Run(ctx, a.Remote, h, "docker rm -f coolify-log-drain")
		return err
	case "custom":
		config = st.Str("logdrain_custom_config")
		parsers = st.Str("logdrain_custom_config_parser")
		if config == "" || FluentBitError(config, false) != "" || FluentBitError(parsers, true) != "" {
			return errors.New("Invalid custom log drain configuration.")
		}
	case "axiom":
		domain := strings.TrimSpace(st.Str("logdrain_axiom_domain"))
		if domain == "" {
			domain = "us-east-1.aws.edge.axiom.co"
		}
		env = "AXIOM_DOMAIN=" + domain + "\nAXIOM_DATASET_NAME=" + st.Str("logdrain_axiom_dataset_name") + "\nAXIOM_API_KEY=" + st.Str("logdrain_axiom_api_key") + "\n"
		config = axiomConfig
	case "newrelic":
		env = "LICENSE_KEY=" + st.Str("logdrain_newrelic_license_key") + "\nBASE_URI=" + st.Str("logdrain_newrelic_base_uri") + "\n"
		config = newRelicConfig
	}
	if env != "" {
		config = strings.Replace(config, "{$serverName}", drainSpace.ReplaceAllString(strings.TrimSpace(h.Str("name")), "-"), 1)
	}
	dir := a.BasePath + "/log-drains"
	path := remote.Quote(dir)
	if _, e := remote.Run(ctx, a.Remote, h, "mkdir -p "+path+"/files", "chmod 700 "+path+" "+path+"/files"); e != nil {
		return e
	}
	for _, file := range [][2]string{{"README.md", "Place files used by a custom log drain in ./files. Fluent Bit reads them under /files (read-only).\n"}, {"parsers.conf", parsers}, {"fluent-bit.conf", config}, {"docker-compose.yml", drainCompose}, {".env", env}} {
		if e := remote.Write(ctx, a.Remote, h, dir+"/"+file[0], file[1]); e != nil {
			return e
		}
	}
	compose := "docker compose -f " + path + "/docker-compose.yml "
	cmds := []string{compose + "pull --quiet --ignore-pull-failures", "docker rm -f coolify-log-drain >/dev/null 2>&1 || true", compose + "up -d"}
	seen := map[string]bool{}
	for _, svc := range a.DB.All("services", "server_id=? AND connect_to_docker_network=1", h.ID()) {
		d := app.Morph(a.DB, svc, "destination")
		if d == nil {
			continue
		}
		network := d.Str("network")
		if networkName.MatchString(network) && !seen[network] {
			seen[network] = true
			cmds = append(cmds, "docker network connect "+remote.Quote(network)+" coolify-log-drain >/dev/null 2>&1 || true")
		}
	}
	_, e := remote.Run(ctx, a.Remote, h, cmds...)
	return e
}

const newRelicConfig = `
[SERVICE]
    Flush     5
    Daemon    off
    Log_Level warn
    Parsers_File  parsers.conf
[INPUT]
    Name              forward
    Buffer_Chunk_Size 1M
    Buffer_Max_Size   6M
[FILTER]
    Name grep
    Match *
    Exclude log ^127\.0\.0\.1\s
[FILTER]
    Name                modify
    Match               *
    Set                 coolify.server_name {$serverName}
    Rename              COOLIFY_APP_NAME coolify.app_name
    Rename              COOLIFY_PROJECT_NAME coolify.project_name
    Rename              COOLIFY_SERVER_IP coolify.server_ip
    Rename              COOLIFY_ENVIRONMENT_NAME coolify.environment_name
    Rename              coolify.resourceName coolify.app_name
    Rename              coolify.projectName coolify.project_name
    Rename              coolify.environmentName coolify.environment_name
    Rename              coolify.serviceName coolify.service_name
    Remove              coolify.resourceName
    Remove              coolify.projectName
    Remove              coolify.environmentName
[OUTPUT]
    Name nrlogs
    Match *
    license_key ${LICENSE_KEY}
    # https://log-api.eu.newrelic.com/log/v1 - EU
    # https://log-api.newrelic.com/log/v1 - US
    base_uri ${BASE_URI}
`
const axiomConfig = `
[SERVICE]
    Flush     5
    Daemon    off
    Log_Level warn
    Parsers_File  parsers.conf
[INPUT]
    Name              forward
    Buffer_Chunk_Size 1M
    Buffer_Max_Size   6M
[FILTER]
    Name grep
    Match *
    Exclude log ^127\.0\.0\.1\s
[FILTER]
    Name                modify
    Match               *
    Set                 coolify.server_name {$serverName}
    Rename              COOLIFY_APP_NAME coolify.app_name
    Rename              COOLIFY_PROJECT_NAME coolify.project_name
    Rename              COOLIFY_SERVER_IP coolify.server_ip
    Rename              COOLIFY_ENVIRONMENT_NAME coolify.environment_name
    Rename              coolify.resourceName coolify.app_name
    Rename              coolify.projectName coolify.project_name
    Rename              coolify.environmentName coolify.environment_name
    Rename              coolify.serviceName coolify.service_name
    Remove              coolify.resourceName
    Remove              coolify.projectName
    Remove              coolify.environmentName
[OUTPUT]
    Name            http
    Match           *
    Host            ${AXIOM_DOMAIN}
    Port            443
    URI             /v1/ingest/${AXIOM_DATASET_NAME}
    # Authorization Bearer should be an API token
    Header Authorization Bearer ${AXIOM_API_KEY}
    compress gzip
    format json
    json_date_key _time
    json_date_format iso8601
    tls On
`
const drainParsers = `
[PARSER]
    Name        empty_line_skipper
    Format      regex
    Regex       /^(?!\s*$).+/
`
const drainVersion = "4"
const drainCompose = `
services:
  coolify-log-drain:
    image: cr.fluentbit.io/fluent/fluent-bit:5.1
    container_name: coolify-log-drain
    command: -c /fluent-bit.conf
    env_file:
      - .env
    volumes:
      - ./fluent-bit.conf:/fluent-bit.conf:ro
      - ./parsers.conf:/parsers.conf:ro
      - ./files:/files:ro
    ports:
      - 127.0.0.1:24224:24224
    labels:
      - coolify.managed=true
      - coolify.logDrainConfigVersion=` + drainVersion + `
    restart: unless-stopped
`
