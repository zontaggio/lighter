package server

const rotate = `log="${TRAEFIK_ACCESS_LOG:-/traefik/access.log}"
max_bytes="${TRAEFIK_ACCESS_LOG_MAX_BYTES:-20971520}"
interval="${TRAEFIK_ACCESS_LOG_ROTATE_INTERVAL:-60}"
keep=5
while true; do
  size=$(stat -c %s "$log" 2>/dev/null || echo 0)
  if [ "$size" -gt "$max_bytes" ]; then
    rm -f "$log.$keep.gz"
    i=$((keep - 1))
    while [ "$i" -ge 1 ]; do
      if [ -f "$log.$i.gz" ]; then mv -f "$log.$i.gz" "$log.$((i + 1)).gz"; fi
      i=$((i - 1))
    done
    if cp "$log" "$log.1"; then
      : > "$log"
      gzip -f "$log.1"
    fi
  fi
  sleep "$interval"
done`

const ensureBridge = `docker network inspect "$net" >/dev/null 2>&1 && exit 0
if docker network create --attachable --ipv6 "$net" >/dev/null 2>&1; then
    case "$(docker network inspect --format '{{range .IPAM.Config}}{{.Gateway}} {{end}}' "$net" 2>/dev/null)" in
        */*) docker network rm "$net" >/dev/null 2>&1 && docker network create --attachable "$net" >/dev/null ;;
    esac
else
    docker network create --attachable "$net" >/dev/null
fi
exit 0`

const connect = `for network in $(docker inspect $(docker ps -a --filter label=coolify.managed=true --format "{{.ID}}") --format='{{range $network, $_ := .NetworkSettings.Networks}}{{println $network}}{{end}}' 2>/dev/null | sort -u); do
    if [ -z "$network" ] || [ "$network" = "bridge" ] || [ "$network" = "host" ] || [ "$network" = "none" ] || [ "$network" = "default" ]; then
        continue
    fi
    if docker network inspect "$network" >/dev/null 2>&1; then
        docker network connect --gw-priority -1 "$network" coolify-proxy >/dev/null 2>&1 || docker network connect "$network" coolify-proxy >/dev/null 2>&1 || true
    fi
done`

var traefikFlags = []string{"--ping=true", "--ping.entrypoint=http", "--api.dashboard=true", "--entrypoints.http.address=:80", "--entrypoints.https.address=:443", "--entrypoints.http.http.encodequerysemicolons=true", "--entryPoints.http.http2.maxConcurrentStreams=250", "--entrypoints.https.http.encodequerysemicolons=true", "--entryPoints.https.http2.maxConcurrentStreams=250", "--entrypoints.https.http3", "--providers.file.directory=/traefik/dynamic/", "--providers.file.watch=true", "--certificatesresolvers.letsencrypt.acme.httpchallenge=true", "--certificatesresolvers.letsencrypt.acme.httpchallenge.entrypoint=http", "--certificatesresolvers.letsencrypt.acme.storage=/traefik/acme.json"}
var logFlags = []string{"--accesslog=true", "--accesslog.filepath=/traefik/access.log", "--accesslog.format=json", "--accesslog.fields.headers.names.Cf-Connecting-Ip=keep", "--accesslog.fields.headers.names.Cf-Ipcountry=keep", "--accesslog.fields.headers.names.Cf-Cache-Status=keep", "--accesslog.fields.headers.names.Cf-Verified-Bot=keep", "--accesslog.fields.headers.names.Cf-Ray=keep", "--accesslog.fields.headers.names.X-Forwarded-For=keep", "--accesslog.fields.headers.names.User-Agent=keep", "--accesslog.fields.headers.names.Referer=keep"}

const rebootCheck = `sh -c 'if [ -f /var/run/reboot-required ]; then echo REBOOT=yes; exit 0; fi; if command -v needrestart >/dev/null 2>&1; then k=$(needrestart -b 2>/dev/null | sed -n "s/^NEEDRESTART-KSTA: *//p"); case "$k" in 2|3) echo REBOOT=yes; exit 0;; 1) echo REBOOT=no; exit 0;; esac; fi; if command -v dnf >/dev/null 2>&1; then o=$(LANG=C dnf needs-restarting -r 2>/dev/null); case "$o" in *"Reboot is required"*) echo REBOOT=yes; exit 0;; *"should not be necessary"*) echo REBOOT=no; exit 0;; esac; fi; if command -v zypper >/dev/null 2>&1; then zypper -q needs-rebooting >/dev/null 2>&1; rc=$?; if [ $rc -eq 102 ]; then echo REBOOT=yes; exit 0; fi; if [ $rc -eq 0 ]; then echo REBOOT=no; exit 0; fi; fi; if [ -d /var/lib/dpkg ]; then echo REBOOT=no; exit 0; fi; echo REBOOT=unknown'`
