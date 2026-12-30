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
stream | mysql $client_safety -u root ${root_password:+"-p$root_password"} ${MYSQL_DATABASE:-default}
