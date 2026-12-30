#!/bin/sh
# Downloads the Coolify source into upstream/ at the commit this project was started from.
# It is left out of the project because T3 Code cannot move Git repositories or folders over 50 MiB.
set -e
cd "$(dirname "$0")"
[ -e upstream ] && { echo "upstream already exists"; exit 1; }
SHA=521498a8b0527260c8bfb0d849695a6d4bfad769
git init -q -b main upstream
cd upstream
git remote add origin https://github.com/coollabsio/coolify.git
git fetch -q --depth 50 origin "$SHA"
git reset -q --hard "$SHA"
echo "upstream restored at $(git rev-parse HEAD)"
