#!/usr/bin/env bash
# Pull a build's base image with retries before `docker build`, so one refused anonymous token does not fail CI (G457).
#
# Red Hat's registry refused the token twice on 2026-11-30 ("brew.registry.redhat.io ... 401 Unauthorized"), failing
# helm-and-dogfood and an e2e-kind job for a reason unrelated to the change under test. With the base pulled first,
# and pinned to a digest, the build finds it in the local image store and asks the registry for nothing.
#
# Usage: scripts/ci_pull_base.sh ARG...
#   An ARG that names a file is a Containerfile: its `ARG BASE_IMAGE=` default is pulled, read the way Docker reads
#   it (the last declaration wins; any case and indentation; quotes and a CRLF line ending removed) (G460).
#   Any other ARG is an image reference and is pulled as given.
#        scripts/ci_pull_base.sh --resolve IMAGE:TAG
#   Prints IMAGE@sha256:DIGEST, resolved with the same retries, and nothing else on stdout (G460). It exits 1
#   unless the registry answered with a sha256 digest.
# CI_PULL_WAIT sets the first wait in seconds (default 10; it doubles each time).
# Exits 1 when an image still cannot be pulled after the last attempt: a missing base is a failure, never a pass.
set -euo pipefail

[ "$#" -gt 0 ] || { echo "usage: $0 CONTAINERFILE|IMAGE... | --resolve IMAGE:TAG" >&2; exit 2; }

retry() {
  local what=$1 wait=${CI_PULL_WAIT:-10}
  shift
  for attempt in 1 2 3 4; do
    if "$@"; then
      echo "$what (attempt $attempt)" >&2
      return 0
    fi
    [ "$attempt" = 4 ] && break
    echo "::warning title=base image::$what failed (attempt $attempt of 4); retrying in ${wait}s" >&2
    sleep "$wait"
    wait=$((wait * 2))
  done
  echo "::error title=base image::$what failed after 4 attempts" >&2
  return 1
}

if [ "$1" = "--resolve" ]; then
  [ "$#" -eq 2 ] || { echo "usage: $0 --resolve IMAGE:TAG" >&2; exit 2; }
  src=$2
  out=$(mktemp)
  trap 'rm -f "$out"' EXIT
  inspect() { docker buildx imagetools inspect "$src" --format '{{json .Manifest}}' >"$out"; }
  retry "resolve $src" inspect || exit 1
  digest=$(sed -n 's/.*"digest"[[:space:]]*:[[:space:]]*"\(sha256:[0-9a-f]\{64\}\)".*/\1/p' "$out" | head -n 1)
  [ -n "$digest" ] || { echo "::error title=base image::$src resolved to no sha256 digest" >&2; exit 1; }
  echo "${src%:*}@${digest}"
  exit 0
fi

for arg in "$@"; do
  if [ -f "$arg" ]; then
    ref=$(tr -d '\r' <"$arg" \
      | sed -n -E "s/^[[:space:]]*[Aa][Rr][Gg][[:space:]]+BASE_IMAGE=[\"']?([^\"'[:space:]]+)[\"']?[[:space:]]*$/\1/p" \
      | tail -n 1)
    [ -n "$ref" ] || { echo "::error title=base image::$arg declares no ARG BASE_IMAGE default"; exit 1; }
  else
    ref=$arg
  fi
  # Amazon's public mirror of Docker's official images refuses a shared runner's address once it has pulled enough
  # ("Data limit exceeded", 2026-12-24). Google's mirror has the same images, so a tag of one is asked for there too.
  second=
  case $ref in
    *@*) ;;
    public.ecr.aws/docker/library/*) second="mirror.gcr.io/library/${ref#public.ecr.aws/docker/library/}" ;;
  esac
  pull_one() {
    docker pull -q "$ref" >/dev/null && return 0
    [ -n "$second" ] || return 1
    echo "$ref was refused; asking for $second" >&2
    docker pull -q "$second" >/dev/null && docker tag "$second" "$ref"
  }
  retry "pulled $ref" pull_one || exit 1
done
