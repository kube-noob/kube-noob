#!/bin/sh
# Looks at your images again and tells you what changed: what is new, what came back, what is late, what was fixed.
#
# Run it from cron, a CI schedule or by hand. It needs kube-noob, curl and skopeo, and no Docker and no cluster.
# What it keeps between runs is the file STORE: put it where the next run finds it.
#
#   IMAGES  a file with one image to a line                                   (images.txt)
#   STORE   what was found so far                                             (findings.json)
#   OUT     the page, the table and the reports of this run                   (out)
#   FROM    the advisories to fetch: a name, or a release of Ubuntu or Debian (Debian Alpine npm PyPI Go Maven)
#   WITHIN  how many days a hole may stay open; "" to be told of no late ones (critical=7 high=30)
#   ACCEPT  what you decided to live with, a file of AcceptedFindings         (accepted.yaml, if it is there)
#   TELL    a command that gets the message when there is something to tell, such as  mail -s kube-noob me@example.com
#           None: nothing is sent.
#
# Ends with 0 when nothing is new or late, 1 when something is, and 5 when it could not look at everything. OUT/missed.txt
# has what it could not look at at all. Without a line in there, 5 means that an image has files nobody knows.
set -u
IMAGES="${IMAGES:-images.txt}" STORE="${STORE:-findings.json}" OUT="${OUT:-out}"
FROM="${FROM:-Debian Alpine npm PyPI Go Maven}" WITHIN="${WITHIN-critical=7 high=30}" ACCEPT="${ACCEPT:-accepted.yaml}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$OUT/reports" "$work/osv"
: > "$OUT/told.txt"
: > "$OUT/missed.txt"
missed=0
miss() { missed=$((missed + 1)); echo "not looked at: $1" | tee -a "$OUT/told.txt" "$OUT/missed.txt" >&2; }

set --
for name in $FROM; do
  base="${name%%:*}"
  if [ ! -f "$work/osv/$base.zip" ]; then
    curl -fsSL --proto '=https' --retry 3 -o "$work/osv/$base.zip" \
      "https://osv-vulnerabilities.storage.googleapis.com/$base/all.zip" || rm -f "$work/osv/$base.zip"
  fi
  if [ -f "$work/osv/$base.zip" ]; then set -- "$@" --only "$name"; else miss "the advisories of $base"; fi
done
if [ "$#" -eq 0 ] || ! kube-noob vuln db "$work"/osv/*.zip "$@" -o "$work/osv.db" --format text > "$work/db.txt" 2>&1; then
  cat "$work/db.txt" >&2 2> /dev/null
  miss "every image: there are no advisories"
fi

count=0
set --
if [ -f "$work/osv.db" ]; then
  while IFS= read -r image || [ -n "$image" ]; do
    image="$(printf '%s' "$image" | tr -d '[:space:]')"
    case "$image" in "" | \#*) continue ;; -*) miss "$image, which is no image" && continue ;; esac
    count=$((count + 1))
    rm -f "$work/image.tar"
    if ! skopeo copy --quiet --override-os linux --override-arch amd64 "docker://$image" \
      "oci-archive:$work/image.tar" < /dev/null; then
      miss "$image could not be fetched"
      continue
    fi
    kube-noob vuln scan "$work/image.tar" --name "$image" --db "$work/osv.db" --fail-on never \
      -o "$OUT/reports/$count.json" --format text < /dev/null > "$OUT/reports/$count.txt" 2> "$work/why.txt"
    code=$?
    # 5: something in the image is not known. The report says so, and the findings are kept with it in mind.
    if [ "$code" -ne 0 ] && [ "$code" -ne 5 ]; then
      miss "$image could not be scanned: $(tail -n 1 "$work/why.txt")"
      continue
    fi
    set -- "$@" -r "$OUT/reports/$count.json"
  done < "$IMAGES"
fi

code=0
if [ "$#" -gt 0 ]; then
  for w in $WITHIN; do set -- "$@" --within "$w"; done
  if [ -f "$ACCEPT" ]; then set -- "$@" --accept "$ACCEPT"; fi
  kube-noob findings -s "$STORE" "$@" --fail-on high --only-new --csv "$OUT/findings.csv" --html "$OUT/findings.html" \
    --format text > "$work/told.txt"
  code=$?
  cat "$work/told.txt" >> "$OUT/told.txt"
elif [ "$missed" -eq 0 ]; then
  miss "anything: $IMAGES names no image"
fi
cat "$OUT/told.txt"
case "$code" in 0 | 1 | 5) ;; *) miss "the findings of this run were not kept (exit $code)" ;; esac
if [ "$missed" -gt 0 ] && [ "$code" -ne 1 ]; then code=5; fi
if [ "$missed" -gt 0 ] || [ "$code" -eq 1 ]; then
  if [ -n "${TELL:-}" ]; then sh -c "$TELL" < "$OUT/told.txt" || { echo "TELL failed" >&2; code=1; }; fi
fi
exit "$code"
