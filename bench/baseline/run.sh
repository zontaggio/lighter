#!/bin/bash
# up: starts the official Coolify 4.7.13 with test data and writes API tokens to .tokens$SLOT.json.
# secrets: only makes the passwords and the key that bench/fork also uses.
# down: removes its containers, volumes, network, and tokens.
# SLOT=1 to 9 starts one more instance beside the first, on port 18000+SLOT.
set -euo pipefail
cd "$(dirname "$0")"
export SLOT="${SLOT:-}" PORT=$((18000 + ${SLOT:-0}))
C="docker compose -p coolify-baseline$SLOT -f compose.yml"
url="http://127.0.0.1:$PORT"
healthy() { for _ in $(seq 120); do curl -fsS -m2 -o /dev/null "$url/api/health" 2>/dev/null && return; sleep 1; done; echo "no answer from $url" >&2; exit 1; }
r() { openssl rand -hex "$1"; }
if [ ! -f .env ]; then
  (umask 077; cat > .env <<EOF
APP_ID=$(r 8)
APP_NAME=Coolify
APP_ENV=production
APP_KEY=base64:$(openssl rand -base64 32)
APP_URL=http://localhost
DB_USERNAME=coolify
DB_PASSWORD=$(r 16)
DB_DATABASE=coolify
DB_HOST=postgres
REDIS_HOST=redis
REDIS_PASSWORD=$(r 16)
PUSHER_APP_ID=$(r 16)
PUSHER_APP_KEY=$(r 16)
PUSHER_APP_SECRET=$(r 16)
ROOT_USERNAME="Root User"
ROOT_USER_EMAIL=root@example.com
ROOT_USER_PASSWORD="Aa1!$(r 12)"
AUTOUPDATE=false
REGISTRY_URL=docker.io
EOF
)
fi
mkdir -p .keys; [ -f .keys/host ] || ssh-keygen -q -t ed25519 -N '' -C baseline-host -f .keys/host
case "${1:-}" in
secrets) ;;
up)
  $C up -d --wait host postgres redis
  $C up -d coolify
  $C exec -T -u root coolify sh -c 'mkdir -p storage/app/ssh/keys storage/app/ssh/mux; cat > "storage/app/ssh/keys/id.root@host.docker.internal"; chown -R www-data:www-data storage/app/ssh; chmod -R 700 storage/app/ssh' < .keys/host
  healthy; $C restart coolify; healthy
  # The seeder uses host.docker.internal, which here is this computer itself. Point it at the disposable host.
  $C exec -T postgres psql -qU coolify -c "update servers set ip='host', \"user\"='root' where id=0"
  $C exec -T coolify php artisan tinker --execute '
    App\Models\InstanceSettings::find(0)->update(["is_api_enabled" => true]);
    App\Models\Team::query()->update(["show_boarding" => false]);
    $user = App\Models\User::find(0);
    $other = App\Models\Team::firstOrCreate(["name" => "e2e-other-team"], ["personal_team" => false]);
    $user->teams()->syncWithoutDetaching([$other->id => ["role" => "owner"]]);
    $member = App\Models\User::firstOrCreate(["email" => "member@example.com"], ["name" => "Member", "password" => "x"]);
    $member->teams()->syncWithoutDetaching([0 => ["role" => "member"]]);
    $make = function ($user, $team, $abilities) { $s = App\Models\PersonalAccessToken::generateSecret(); $t = $user->tokens()->create(["name" => "contract", "token" => hash("sha256", $s), "abilities" => $abilities, "team_id" => $team]); return $t->id."|".$s; };
    $out = ["root" => $make($user, 0, ["root"]), "otherTeamRoot" => $make($user, $other->id, ["root"]), "member" => $make($member, 0, ["read"])];
    foreach (["read", "write", "delete", "deploy"] as $a) { $out[$a] = $make($user, 0, [$a]); }
    $out["read:sensitive"] = $make($user, 0, ["read", "read:sensitive"]);
    echo "TOKENS".json_encode($out)."\n";' | sed -n 's/^TOKENS//p' > ".tokens$SLOT.json"
  chmod 600 ".tokens$SLOT.json"; [ -s ".tokens$SLOT.json" ]; echo "$url is ready" ;;
down) $C down -v --remove-orphans; rm -f ".tokens$SLOT.json" ;;
*) echo "usage: [SLOT=n] $0 up|down"; exit 1 ;;
esac
