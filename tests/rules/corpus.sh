#!/usr/bin/env bash
# Count findings per rule set across real source trees, to catch false positives on code.
#
#   BL=/path/to/betterleaks tests/rules/corpus.sh <workdir> <config.toml>...
#
# Shallow/sparse-clones the corpus below into <workdir> (once; delete it to refresh) and prints
# a findings table. Cloned code is only scanned: nothing in it is built or run.
set -euo pipefail
BL=${BL:-betterleaks}
work=$1; shift
mkdir -p "$work"
get() { # name owner/repo [sparse paths...]
  local name=$1 repo=$2; shift 2
  [ -d "$work/$name" ] && return
  if [ $# -gt 0 ]; then
    git clone -q --depth 1 --filter=blob:none --sparse "https://github.com/$repo" "$work/$name"
    git -C "$work/$name" sparse-checkout set "$@"
  else
    git clone -q --depth 1 "https://github.com/$repo" "$work/$name"
  fi
  rm -rf "$work/$name/.git"
  find "$work/$name" -name vendor -type d -prune -exec rm -rf {} +
}
get requests        psf/requests
get django          django/django django
get ha-core         home-assistant/core homeassistant/components
get ansible         ansible/ansible lib
get next-auth       nextauthjs/next-auth
get supabase-js     supabase/supabase-js
get caddy           caddyserver/caddy
get traefik         traefik/traefik
get helm            helm/helm
get vault           hashicorp/vault api command
get bitnami         bitnami/charts bitnami/postgresql bitnami/redis bitnami/keycloak bitnami/wordpress bitnami/mysql bitnami/mongodb
get ha-docs         home-assistant/home-assistant.io source/_integrations
get awesome-compose docker/awesome-compose
get homelab         khuedoan/homelab

printf '%-16s' repo; for c in "$@"; do printf '%14s' "$(basename "$c" .toml)"; done; echo
declare -A total
for dir in "$work"/*/; do
  name=$(basename "$dir"); printf '%-16s' "$name"
  for c in "$@"; do
    n=$("$BL" dir "$dir" --config "$c" --report-format json --report-path - --no-banner --no-color \
          --log-level fatal --max-target-megabytes 2 --exit-code 0 |
        python3 -I -c 'import json,sys; print(len(json.load(sys.stdin) or []))')
    total[$c]=$(( ${total[$c]:-0} + n )); printf '%14s' "$n"
  done; echo
done
printf '%-16s' TOTAL; for c in "$@"; do printf '%14s' "${total[$c]}"; done; echo
