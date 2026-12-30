stream > "$backup.db" || fail 'The backup cannot be read. Nothing was changed.'
[ "$(head -c 15 "$backup.db")" = 'SQLite format 3' ] || { rm -f "$backup.db"; fail 'The backup is not a SQLite database. Nothing was changed.'; }
sqlite3 -bail '/var/lib/sqlite/DBFILE' '.timeout 10000' ".restore $backup.db"; status=$?; rm -f "$backup.db"; exit $status
