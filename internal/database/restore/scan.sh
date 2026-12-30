command -v awk >/dev/null 2>&1 || { echo 'Blocked PostgreSQL restore: awk is required to scan the backup.'; exit 1; }
scan_input() {
  if [ "$(od -An -tx1 -N2 '/tmp/IMPORT_PATH' | tr -d ' \n')" = 1f8b ]; then
    gunzip -c '/tmp/IMPORT_PATH'
  else
    cat '/tmp/IMPORT_PATH'
  fi
}
header=$(scan_input | head -c 5)
tar_magic=$(scan_input | head -c 262 | tail -c 5)
if [ "$header" = 'PGDMP' ] || [ "$tar_magic" = 'ustar' ]; then
  inspect=$(mktemp)
  trap 'rm -f "$inspect"' EXIT
  if ! scan_input > "$inspect"; then
    echo 'Blocked PostgreSQL restore: unable to inspect custom archive.'; exit 1
  fi
  if ! pg_restore -l "$inspect" >/dev/null 2>&1; then
    echo 'Blocked PostgreSQL restore: unable to inspect custom archive.'; exit 1
  fi
  if { { pg_restore -f - "$inspect" 2>/dev/null || rm -f "$inspect"; } | LC_ALL=C awk 'data { if ($0 == "\\." || $0 == "\\.\r") data = 0; next }
{ print }
unsure { next }
/[\200-\377][\\'\''"$*\/:-]/ { unsure = 1; next }
{
  top = state == ""; copies = 0; commented = 0
  lex($0)
  if (copies && !unsure) {
    if (top && copies == 1 && !commented && state == "" && $0 ~ /^COPY .* FROM stdin;$/) data = 1
    else unsure = 1
  }
}
function lex(line,   i, tok) {
  while (line != "") {
    if (state == "c") {
      if (!match(line, /\/\*|\*\//)) return
      if (substr(line, RSTART, 1) == "/") depth++
      else if (--depth == 0) state = ""
      line = substr(line, RSTART + 2)
    } else if (state == "q") {
      if (!match(line, /\\*'\''/)) return
      if (RLENGTH % 2 == 0) { unsure = 1; return }
      state = ""; line = substr(line, RSTART + RLENGTH)
    } else if (state == "d" || state == "$") {
      tok = state == "d" ? "\"" : tag
      if (!(i = index(line, tok))) return
      state = ""; line = substr(line, i + length(tok))
    } else {
      if (!match(line, /--|\/\*|['\''"$:\\]|[A-Za-z_\200-\377][A-Za-z0-9_$\200-\377]*/)) return
      tok = substr(line, RSTART, RLENGTH); line = substr(line, RSTART + RLENGTH)
      if (tok == "--") { commented = 1; return }
      if (tok == "/*") { commented = 1; state = "c"; depth = 1 }
      else if (tok == "'\''") state = "q"
      else if (tok == "\"") state = "d"
      else if (tok == "$") {
        if (match(line, /^([A-Za-z_\200-\377][A-Za-z0-9_\200-\377]*)?\$/)) { state = "$"; tag = "$" substr(line, 1, RLENGTH); line = substr(line, RLENGTH + 1) }
      } else if (tok == ":") {
        if (substr(line, 1, 1) == ":") line = substr(line, 2)
        else if (line ~ /^[A-Za-z0-9_\200-\377'\''"]/) { unsure = 1; return }
      } else if (tok == "\\") {
        if (line ~ /^[;:]/) line = substr(line, 2)
        else { if (!(line ~ /^(connect|c|restrict|unrestrict)([ \t]|$)/ && !index(line, "\\"))) unsure = 1; return }
      } else if (tolower(tok) == "copy") copies++
    }
  }
}' || echo '\! from program'; } | LC_ALL=C grep -Eiq '(^|[^\\])(\\\\)*\\(!|(o|out|gx?|w|write)[[:space:]][^\\]*\||copy[[:space:]].*program|(setenv|e|edit|ef|ev|i|ir|include|include_relative)([[:space:]]|$)|([^nbv[:space:]\\]|[nbv][^[:space:]\\])[^[:space:]\\]*[[:space:]][^\\]*`)' || { { pg_restore -f - "$inspect" 2>/dev/null || rm -f "$inspect"; } | LC_ALL=C awk 'data { if ($0 == "\\." || $0 == "\\.\r") data = 0; next }
{ print }
unsure { next }
/[\200-\377][\\'\''"$*\/:-]/ { unsure = 1; next }
{
  top = state == ""; copies = 0; commented = 0
  lex($0)
  if (copies && !unsure) {
    if (top && copies == 1 && !commented && state == "" && $0 ~ /^COPY .* FROM stdin;$/) data = 1
    else unsure = 1
  }
}
function lex(line,   i, tok) {
  while (line != "") {
    if (state == "c") {
      if (!match(line, /\/\*|\*\//)) return
      if (substr(line, RSTART, 1) == "/") depth++
      else if (--depth == 0) state = ""
      line = substr(line, RSTART + 2)
    } else if (state == "q") {
      if (!match(line, /\\*'\''/)) return
      if (RLENGTH % 2 == 0) { unsure = 1; return }
      state = ""; line = substr(line, RSTART + RLENGTH)
    } else if (state == "d" || state == "$") {
      tok = state == "d" ? "\"" : tag
      if (!(i = index(line, tok))) return
      state = ""; line = substr(line, i + length(tok))
    } else {
      if (!match(line, /--|\/\*|['\''"$:\\]|[A-Za-z_\200-\377][A-Za-z0-9_$\200-\377]*/)) return
      tok = substr(line, RSTART, RLENGTH); line = substr(line, RSTART + RLENGTH)
      if (tok == "--") { commented = 1; return }
      if (tok == "/*") { commented = 1; state = "c"; depth = 1 }
      else if (tok == "'\''") state = "q"
      else if (tok == "\"") state = "d"
      else if (tok == "$") {
        if (match(line, /^([A-Za-z_\200-\377][A-Za-z0-9_\200-\377]*)?\$/)) { state = "$"; tag = "$" substr(line, 1, RLENGTH); line = substr(line, RLENGTH + 1) }
      } else if (tok == ":") {
        if (substr(line, 1, 1) == ":") line = substr(line, 2)
        else if (line ~ /^[A-Za-z0-9_\200-\377'\''"]/) { unsure = 1; return }
      } else if (tok == "\\") {
        if (line ~ /^[;:]/) line = substr(line, 2)
        else { if (!(line ~ /^(connect|c|restrict|unrestrict)([ \t]|$)/ && !index(line, "\\"))) unsure = 1; return }
      } else if (tolower(tok) == "copy") copies++
    }
  }
}' || echo '\! from program'; } | LC_ALL=C tr -d '~' | LC_ALL=C tr '\n\r' '~~' | LC_ALL=C grep -Eiq '(from|to)([[:space:]]|~|/\*.*\*/|--[^~]*~)+program|lo_(import|export)([[:space:]]|~|/\*.*\*/|--[^~]*~)*\(|alter([[:space:]]|~|/\*.*\*/|--[^~]*~)+system([[:space:]]|~|/\*.*\*/|--[^~]*~)+(set|reset)'; then
    echo 'Blocked PostgreSQL restore: the backup contains a COPY ... PROGRAM, psql shell command, lo_import/lo_export, or ALTER SYSTEM pattern. If you trust this dump, restore it from the database container terminal.'; exit 1
  fi
  if [ ! -f "$inspect" ]; then
    echo 'Blocked PostgreSQL restore: unable to inspect custom archive.'; exit 1
  fi
elif { scan_input | LC_ALL=C awk 'data { if ($0 == "\\." || $0 == "\\.\r") data = 0; next }
{ print }
unsure { next }
/[\200-\377][\\'\''"$*\/:-]/ { unsure = 1; next }
{
  top = state == ""; copies = 0; commented = 0
  lex($0)
  if (copies && !unsure) {
    if (top && copies == 1 && !commented && state == "" && $0 ~ /^COPY .* FROM stdin;$/) data = 1
    else unsure = 1
  }
}
function lex(line,   i, tok) {
  while (line != "") {
    if (state == "c") {
      if (!match(line, /\/\*|\*\//)) return
      if (substr(line, RSTART, 1) == "/") depth++
      else if (--depth == 0) state = ""
      line = substr(line, RSTART + 2)
    } else if (state == "q") {
      if (!match(line, /\\*'\''/)) return
      if (RLENGTH % 2 == 0) { unsure = 1; return }
      state = ""; line = substr(line, RSTART + RLENGTH)
    } else if (state == "d" || state == "$") {
      tok = state == "d" ? "\"" : tag
      if (!(i = index(line, tok))) return
      state = ""; line = substr(line, i + length(tok))
    } else {
      if (!match(line, /--|\/\*|['\''"$:\\]|[A-Za-z_\200-\377][A-Za-z0-9_$\200-\377]*/)) return
      tok = substr(line, RSTART, RLENGTH); line = substr(line, RSTART + RLENGTH)
      if (tok == "--") { commented = 1; return }
      if (tok == "/*") { commented = 1; state = "c"; depth = 1 }
      else if (tok == "'\''") state = "q"
      else if (tok == "\"") state = "d"
      else if (tok == "$") {
        if (match(line, /^([A-Za-z_\200-\377][A-Za-z0-9_\200-\377]*)?\$/)) { state = "$"; tag = "$" substr(line, 1, RLENGTH); line = substr(line, RLENGTH + 1) }
      } else if (tok == ":") {
        if (substr(line, 1, 1) == ":") line = substr(line, 2)
        else if (line ~ /^[A-Za-z0-9_\200-\377'\''"]/) { unsure = 1; return }
      } else if (tok == "\\") {
        if (line ~ /^[;:]/) line = substr(line, 2)
        else { if (!(line ~ /^(connect|c|restrict|unrestrict)([ \t]|$)/ && !index(line, "\\"))) unsure = 1; return }
      } else if (tolower(tok) == "copy") copies++
    }
  }
}' || echo '\! from program'; } | LC_ALL=C grep -Eiq '(^|[^\\])(\\\\)*\\(!|(o|out|gx?|w|write)[[:space:]][^\\]*\||copy[[:space:]].*program|(setenv|e|edit|ef|ev|i|ir|include|include_relative)([[:space:]]|$)|([^nbv[:space:]\\]|[nbv][^[:space:]\\])[^[:space:]\\]*[[:space:]][^\\]*`)' || { scan_input | LC_ALL=C awk 'data { if ($0 == "\\." || $0 == "\\.\r") data = 0; next }
{ print }
unsure { next }
/[\200-\377][\\'\''"$*\/:-]/ { unsure = 1; next }
{
  top = state == ""; copies = 0; commented = 0
  lex($0)
  if (copies && !unsure) {
    if (top && copies == 1 && !commented && state == "" && $0 ~ /^COPY .* FROM stdin;$/) data = 1
    else unsure = 1
  }
}
function lex(line,   i, tok) {
  while (line != "") {
    if (state == "c") {
      if (!match(line, /\/\*|\*\//)) return
      if (substr(line, RSTART, 1) == "/") depth++
      else if (--depth == 0) state = ""
      line = substr(line, RSTART + 2)
    } else if (state == "q") {
      if (!match(line, /\\*'\''/)) return
      if (RLENGTH % 2 == 0) { unsure = 1; return }
      state = ""; line = substr(line, RSTART + RLENGTH)
    } else if (state == "d" || state == "$") {
      tok = state == "d" ? "\"" : tag
      if (!(i = index(line, tok))) return
      state = ""; line = substr(line, i + length(tok))
    } else {
      if (!match(line, /--|\/\*|['\''"$:\\]|[A-Za-z_\200-\377][A-Za-z0-9_$\200-\377]*/)) return
      tok = substr(line, RSTART, RLENGTH); line = substr(line, RSTART + RLENGTH)
      if (tok == "--") { commented = 1; return }
      if (tok == "/*") { commented = 1; state = "c"; depth = 1 }
      else if (tok == "'\''") state = "q"
      else if (tok == "\"") state = "d"
      else if (tok == "$") {
        if (match(line, /^([A-Za-z_\200-\377][A-Za-z0-9_\200-\377]*)?\$/)) { state = "$"; tag = "$" substr(line, 1, RLENGTH); line = substr(line, RLENGTH + 1) }
      } else if (tok == ":") {
        if (substr(line, 1, 1) == ":") line = substr(line, 2)
        else if (line ~ /^[A-Za-z0-9_\200-\377'\''"]/) { unsure = 1; return }
      } else if (tok == "\\") {
        if (line ~ /^[;:]/) line = substr(line, 2)
        else { if (!(line ~ /^(connect|c|restrict|unrestrict)([ \t]|$)/ && !index(line, "\\"))) unsure = 1; return }
      } else if (tolower(tok) == "copy") copies++
    }
  }
}' || echo '\! from program'; } | LC_ALL=C tr -d '~' | LC_ALL=C tr '\n\r' '~~' | LC_ALL=C grep -Eiq '(from|to)([[:space:]]|~|/\*.*\*/|--[^~]*~)+program|lo_(import|export)([[:space:]]|~|/\*.*\*/|--[^~]*~)*\(|alter([[:space:]]|~|/\*.*\*/|--[^~]*~)+system([[:space:]]|~|/\*.*\*/|--[^~]*~)+(set|reset)'; then
  echo 'Blocked PostgreSQL restore: the backup contains a COPY ... PROGRAM, psql shell command, lo_import/lo_export, or ALTER SYSTEM pattern. If you trust this dump, restore it from the database container terminal.'; exit 1
fi
