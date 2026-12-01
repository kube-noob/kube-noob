#!/usr/bin/env bash
# Pull a build's base image with retries before `docker build`, so one refused anonymous token does not fail CI (G457).
#
# Red Hat's registry refused the token twice on 2026-11-30 ("brew.registry.redhat.io ... 401 Unauthorized"), failing
# helm-and-dogfood and an e2e-kind job for a reason unrelated to the change under test. With the base pulled first,
# and pinned to a digest, the build finds it in the local image store and asks the registry for nothing.
#
# Usage: scripts/ci_pull_base.sh ARG...
#   An ARG that names a file is a Containerfile: its `ARG BASE_IMAGE=` default is pulled.
#   Any other ARG is an image reference and is pulled as given.
# CI_PULL_WAIT sets the first wait in seconds (default 10; it doubles each time).
# Exits 1 when an image still cannot be pulled after the last attempt: a missing base is a failure, never a pass.
set -euo pipefail

[ "$#" -gt 0 ] || { echo "usage: $0 CONTAINERFILE|IMAGE..." >&2; exit 2; }

pull() {
  local ref=$1 wait=${CI_PULL_WAIT:-10}
  for attempt in 1 2 3 4; do
    if docker pull -q "$ref" >/dev/null; then
      echo "pulled $ref (attempt $attempt)"
      return 0
    fi
    [ "$attempt" = 4 ] && break
    echo "::warning title=base image::pull of $ref failed (attempt $attempt of 4); retrying in ${wait}s"
    sleep "$wait"
    wait=$((wait * 2))
  done
  echo "::error title=base image::could not pull $ref after 4 attempts"
  return 1
}

for arg in "$@"; do
  if [ -f "$arg" ]; then
    ref=$(sed -n 's/^ARG BASE_IMAGE=//p' "$arg" | head -n 1)
    [ -n "$ref" ] || { echo "::error title=base image::$arg declares no ARG BASE_IMAGE default"; exit 1; }
  else
    ref=$arg
  fi
  pull "$ref" || exit 1
done
