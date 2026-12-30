if is_tar; then
  extract_tar
  use_single_tar_member || fail 'A tar backup must contain exactly one SQL dump. Nothing was changed.'
fi
is_text || fail 'Unsupported backup format. Use an SQL dump. Nothing was changed.'
if stream | LC_ALL=C grep -Eq '(^|[^\\])(\\\\)*\\[!TPe.]' || stream | LC_ALL=C grep -Eiq '^[[:space:]]*(system|tee|pager|edit|source)([[:space:]]|;|$)'; then
  fail 'Blocked restore: the backup contains a mysql client command (system, tee, pager, edit or source). If you trust this dump, restore it from the database container terminal. Nothing was changed.'
fi
