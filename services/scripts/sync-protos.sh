#!/usr/bin/env bash
# Pin a new OpenShell release: copy its protos and regenerate. Run the conformance suite afterwards.
set -euo pipefail
REF=${1:?usage: sync-protos.sh <openshell git ref>}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
env -u GIT_CONFIG -u GIT_CONFIG_PARAMETERS -u GIT_DIR -u GIT_WORK_TREE \
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 \
  GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null \
  git clone --depth 1 --branch "$REF" https://github.com/NVIDIA/OpenShell.git "$tmp/os"
cd "$(dirname "$0")/.."
admission_dir=$(cd ../admission && pwd)
# Community scans dependency metadata, not the source archive or proto bytes.
echo "Source archive and proto bytes are unassessed by dependency screening." >&2
find "$tmp/os" -type f ! -path '*/.git/*' \( \
  -name package.json -o -name package-lock.json -o -name yarn.lock -o -name pnpm-lock.yaml -o \
  -name pyproject.toml -o -name '*requirements*.txt' -o -name setup.cfg -o -name poetry.lock -o \
  -name uv.lock -o -name Gemfile -o -name Gemfile.lock -o -name '*.gemspec' \) -print0 > "$tmp/manifests"
while IFS= read -r -d '' manifest; do
  echo "Screening dependency manifest: ${manifest#"$tmp/os/"}" >&2
  uv run --directory "$admission_dir" --with requests python -m rl_admission scan-dependencies "$manifest"
done < "$tmp/manifests"
for f in extension supervisor_middleware gateway_interceptor openshell sandbox datamodel options; do cp "$tmp/os/proto/$f.proto" proto/openshell/; done
echo "Copied from https://github.com/NVIDIA/OpenShell ref $REF ($(git -C "$tmp/os" rev-parse HEAD)) (Apache-2.0). Regenerate with services/scripts/gen-proto.sh" > proto/openshell/SOURCE.txt
./scripts/gen-proto.sh
