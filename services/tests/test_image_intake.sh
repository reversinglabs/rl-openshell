#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export PATH="$tmp:$PATH" LOG="$tmp/log"
# Never use a real registry client, even if a regression skips the gate.
cat > "$tmp/uv" <<'EOF'
#!/usr/bin/env bash
printf 'scan %s\n' "${*: -1}" >> "$LOG"
case "${*: -1}" in pkg:*) ;; *) test -f "${*: -1}" || exit 1 ;; esac
exit "${SCAN_RC:-0}"
EOF
cat > "$tmp/docker" <<'EOF'
#!/usr/bin/env bash
printf 'docker %s\n' "$1" >> "$LOG"
EOF
chmod +x "$tmp/uv" "$tmp/docker"
make images BINS=rl-inspect DEPENDENCY_INPUTS='pkg:npm/example@1.0.0' 2> "$tmp/err"
test "$(sed -n '1p' "$LOG")" = 'scan pkg:npm/example@1.0.0'
test "$(sed -n '2p' "$LOG")" = 'docker build'
grep -q 'Unassessed.*Go modules, C libraries, OCI images, and arbitrary archive bytes' "$tmp/err"
: > "$LOG"
make images BINS=rl-inspect DEPENDENCY_INPUTS='Makefile' 2> "$tmp/err"
test "$(sed -n '1p' "$LOG")" = "scan $PWD/Makefile"
test "$(sed -n '2p' "$LOG")" = 'docker build'
: > "$LOG"
if make images BINS=rl-inspect DEPENDENCY_INPUTS='missing-manifest.json' 2> "$tmp/err"; then
  echo 'missing manifest allowed promotion' >&2
  exit 1
fi
test "$(wc -l < "$LOG" | tr -d ' ')" = 1
: > "$LOG"
if make push BINS=rl-inspect DEPENDENCY_INPUTS=' ' 2> "$tmp/err"; then
  echo 'empty screening inputs allowed promotion' >&2
  exit 1
fi
test ! -s "$LOG"
grep -q 'DEPENDENCY_INPUTS must contain' "$tmp/err"
: > "$LOG"
for scan_rc in 1 2; do
  : > "$LOG"
  if SCAN_RC="$scan_rc" make push DEPENDENCY_INPUTS='pkg:npm/example@1.0.0' 2> "$tmp/err"; then
    echo "screening rc=$scan_rc allowed promotion" >&2
    exit 1
  fi
  test "$(cat "$LOG")" = 'scan pkg:npm/example@1.0.0'
done
: > "$LOG"
make push DEPENDENCY_INPUTS='pkg:npm/example@1.0.0' 2> "$tmp/err"
test "$(sed -n '1p' "$LOG")" = 'scan pkg:npm/example@1.0.0'
test "$(sed -n '2,4p' "$LOG")" = "$(printf 'docker push\ndocker push\ndocker push')"
test "$(wc -l < "$LOG" | tr -d ' ')" = 4

inspect_digest="sha256:$(printf '%064d' 1)"
enrich_digest="sha256:$(printf '%064d' 2)"
interceptor_digest="sha256:$(printf '%064d' 3)"
helm template release ../deploy/helm/rl-openshell \
  --set image.registry=example.test/release \
  --set insight.url=https://insight.example.test \
  --set-string image.digests.inspect="$inspect_digest" \
  --set-string image.digests.enrich="$enrich_digest" \
  --set-string image.digests.interceptor="$interceptor_digest" > "$tmp/rendered.yaml"
for image in "rl-inspect@$inspect_digest" "rl-enrich@$enrich_digest" "rl-interceptor@$interceptor_digest"; do
  grep -Fxq "          image: example.test/release/$image" "$tmp/rendered.yaml"
done
echo 'image intake: 7 gate checks and 3 rendered digest references passed'
