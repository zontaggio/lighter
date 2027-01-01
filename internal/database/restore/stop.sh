test -r /proc/self/environ && command -v grep >/dev/null && command -v tr >/dev/null || exit 1
round=0
while [ "$round" -lt 30 ]; do
  found=
  for path in /proc/[0-9]*/environ; do
    [ -r "$path" ] || continue
    if tr '\000' '\n' < "$path" 2>/dev/null | grep -Fxq "LIGHTER_IMPORT=$1"; then
      pid=${path#/proc/}
      pid=${pid%/environ}
      [ "$pid" -gt 1 ] || exit 1
      found=1
      if [ "$round" -lt 10 ]; then kill -TERM "$pid"; else kill -KILL "$pid"; fi
    fi
  done
  if [ -z "$found" ]; then rm -rf "/tmp/lighter-$1"; exit $?; fi
  round=$((round + 1))
  sleep 1
done
exit 1
