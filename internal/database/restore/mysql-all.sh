command -v awk >/dev/null 2>&1 || fail 'awk is required to skip the system databases of the backup. Nothing was changed.'
if { stream | awk 'function database(line) {
  if (index(line, "`") > 0) { sub(/^[^`]*`/, "", line); sub(/`.*$/, "", line); return tolower(line) }
  gsub(/\/\*[^*]*\*\//, " ", line)
  line = tolower(line)
  sub(/^[ \t]*(use|create[ \t]+(database|schema))[ \t]+/, "", line)
  sub(/^if[ \t]+not[ \t]+exists[ \t]+/, "", line)
  sub(/[ \t;].*$/, "", line)
  return line
}
function is_system(name) { return name == "mysql" || name == "sys" || name == "performance_schema" || name == "information_schema" }
/^-- Current Database: `/ { skip = is_system(database($0)) }
tolower($0) ~ /^[ \t]*use[ \t]/ { skip = is_system(database($0)) }
tolower($0) ~ /^[ \t]*create[ \t]+(database|schema)[ \t]/ { if (is_system(database($0))) { next } skip = 0 }
/^\/\*!40103 SET TIME_ZONE=@OLD_TIME_ZONE/ { skip = 0 }
!skip { print }' || echo 'Coolify could not filter the system databases of the backup;'; } | LC_ALL=C awk 'function emit(t,   r, k) {
  if (dl != ";") { r = ""; while ((k = index(t, dl)) > 0) { r = r substr(t, 1, k - 1) ";"; t = substr(t, k + length(dl)) } t = r t }
  gsub(/;/, "\n", t)
  printf "%s", t
}
function lex(t,   c) {
  while (t != "") {
    if (st == "l") { return }
    if (st == "c") { if (!match(t, /\*\//)) { return } t = substr(t, RSTART + 2); st = ""; emit(" "); continue }
    if (st == "b") { if (!match(t, /`/)) { emit(t); return } emit(substr(t, 1, RSTART)); t = substr(t, RSTART + 1); st = ""; continue }
    if (st == "d") {
      if (!match(t, /["\\]/)) { emit(t); return }
      if (substr(t, RSTART, 1) == "\\") { emit(substr(t, 1, RSTART + 1)); t = substr(t, RSTART + 2); continue }
      emit(substr(t, 1, RSTART)); t = substr(t, RSTART + 1); st = ""; continue
    }
    if (!match(t, /["`#\\]|--|\/\*|\*\//)) { emit(t); return }
    emit(substr(t, 1, RSTART - 1)); c = substr(t, RSTART, RLENGTH); t = substr(t, RSTART + RLENGTH)
    if (c == "\"") { st = "d"; emit(c) }
    else if (c == "`") { st = "b"; emit(c) }
    else if (c == "#") { st = "l" }
    else if (c == "--") { if ((t == "" && eol) || t ~ /^[ \t\r\f\v]/) { st = "l" } else { emit(c) } }
    else if (c == "/*") { if (t ~ /^M?!/) { sub(/^M?![0-9]*/, "", t) } else { st = "c" } emit(" ") }
    else if (c == "*/") { emit(" ") }
    else {
      if (substr(t, 1, 1) == "d") { sub(/^d[ \t]*/, "", t); dl = t; sub(/[ \t].*$/, "", dl); t = substr(t, length(dl) + 1); if (dl == "") { dl = ";" } }
      else { t = substr(t, 2) }
      emit(";")
    }
  }
}
BEGIN { dl = ";" }
{
  if (st == "l") { st = "" }
  if (st == "" && tolower($0) ~ /^[ \t]*delimiter[ \t]/) {
    dl = $0; sub(/^[ \t]*[^ \t]+[ \t]+/, "", dl); sub(/[ \t].*$/, "", dl); if (dl == "") { dl = ";" }
    printf "\n"; next
  }
  n = split($0, p, "'\''")
  for (i = 1; i <= n; i++) {
    eol = i == n
    if (i > 1) {
      if (st == "s") { if (!esc) { st = ""; emit("'\'''\''") } }
      else if (st == "") { st = "s" }
      else { p[i] = "'\''" p[i] }
    }
    if (st == "s") { esc = match(p[i], /\\+$/) && RLENGTH % 2 } else { lex(p[i]) }
  }
  esc = 0
  printf " "
}
END { printf "\n" }' | LC_ALL=C grep -Eiq '^[[:space:]]*(grant|revoke|(create([[:space:]]+or[[:space:]]+replace)?|alter|drop|rename)[[:space:]]+(user|role)|set[[:space:]]+(password|default[[:space:]]+role))([^a-z0-9_$]|$)|^[[:space:]]*use[[:space:]]+[`"]?(mysql|sys|performance_schema|information_schema)([`"]|([^a-z0-9_$]|$))|(^|[^a-z0-9_$.])[`"]?mysql[`"]?[[:space:]]*[.][[:space:]]*[`"]?(user|global_priv|db|tables_priv|columns_priv|procs_priv|proxies_priv|roles_mapping|role_edges|default_roles|password_history|global_grants)([^a-z0-9_$]|$)'; then
  fail 'Blocked restore: the backup changes users, passwords, or privileges outside the system databases. Turn on "Restore users and privileges" to restore them. Nothing was changed.'
fi
client_safety=
if mysql --help 2>/dev/null | grep -q -e '--sandbox'; then
  client_safety=--sandbox
elif mysql --help 2>/dev/null | grep -q -e '--commands'; then
  client_safety=--commands=FALSE
fi
root_password=${MYSQL_ROOT_PASSWORD:-}
if ! mysql -u root ${root_password:+"-p$root_password"} -N -e 'SELECT 1' >/dev/null 2>&1 && mysql -u root -N -e 'SELECT 1' >/dev/null 2>&1; then
  root_password=
fi
for pid in $(mysql -u root ${root_password:+"-p$root_password"} -N -e "SELECT id FROM information_schema.processlist WHERE user != 'root';"); do mysql -u root ${root_password:+"-p$root_password"} -e "KILL $pid" 2>/dev/null || true; done
mysql -u root ${root_password:+"-p$root_password"} -N -e "SELECT CONCAT('DROP DATABASE IF EXISTS \`',schema_name,'\`;') FROM information_schema.schemata WHERE schema_name NOT IN ('information_schema','mysql','performance_schema','sys');" | mysql -u root ${root_password:+"-p$root_password"} || exit 1
mysql -u root ${root_password:+"-p$root_password"} -e "CREATE DATABASE IF NOT EXISTS \`${MYSQL_DATABASE:-default}\`;" || exit 1
{ stream | awk 'function database(line) {
  if (index(line, "`") > 0) { sub(/^[^`]*`/, "", line); sub(/`.*$/, "", line); return tolower(line) }
  gsub(/\/\*[^*]*\*\//, " ", line)
  line = tolower(line)
  sub(/^[ \t]*(use|create[ \t]+(database|schema))[ \t]+/, "", line)
  sub(/^if[ \t]+not[ \t]+exists[ \t]+/, "", line)
  sub(/[ \t;].*$/, "", line)
  return line
}
function is_system(name) { return name == "mysql" || name == "sys" || name == "performance_schema" || name == "information_schema" }
/^-- Current Database: `/ { skip = is_system(database($0)) }
tolower($0) ~ /^[ \t]*use[ \t]/ { skip = is_system(database($0)) }
tolower($0) ~ /^[ \t]*create[ \t]+(database|schema)[ \t]/ { if (is_system(database($0))) { next } skip = 0 }
/^\/\*!40103 SET TIME_ZONE=@OLD_TIME_ZONE/ { skip = 0 }
!skip { print }' || echo 'Coolify could not filter the system databases of the backup;'; } | mysql $client_safety -u root ${root_password:+"-p$root_password"} ${MYSQL_DATABASE:-default}
