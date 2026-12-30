client_safety=
if mysql --help 2>/dev/null | grep -q -e '--sandbox'; then
  client_safety=--sandbox
elif mysql --help 2>/dev/null | grep -q -e '--commands'; then
  client_safety=--commands=FALSE
fi
if [ "$(stream | grep -c '^USE `')" -gt 1 ]; then
  fail 'This backup contains more than one database. Select "Backup contains all databases" to restore it. Nothing was changed.'
fi
if [ -n "${MYSQL_USER:-}" ]; then
  stream | mysql $client_safety -u "$MYSQL_USER" "-p$MYSQL_PASSWORD" "$MYSQL_DATABASE"
  exit $?
fi
root_password=${MYSQL_ROOT_PASSWORD:-}
if ! mysql -u root ${root_password:+"-p$root_password"} -N -e 'SELECT 1' >/dev/null 2>&1 && mysql -u root -N -e 'SELECT 1' >/dev/null 2>&1; then
  root_password=
fi
stream | mysql $client_safety -u root ${root_password:+"-p$root_password"} "$MYSQL_DATABASE"
