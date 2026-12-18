#!/usr/bin/env bash
# Regenerate Go stubs for the OpenShell extension protos.
# OpenShell's protos carry no go_package option, so every file needs an M mapping.
# Requires: protoc (or `python3 -m grpc_tools.protoc`), protoc-gen-go, protoc-gen-go-grpc on PATH.
set -euo pipefail
cd "$(dirname "$0")/.."
MOD=github.com/reversinglabs/rl-openshell
PROTOC=${PROTOC:-protoc}
M=(--go_opt=module=$MOD --go-grpc_opt=module=$MOD)
map() { M+=(--go_opt=M$1.proto=$MOD/gen/$2 --go-grpc_opt=M$1.proto=$MOD/gen/$2); }
map extension extensionv1; map supervisor_middleware middlewarev1; map gateway_interceptor interceptorv1
map openshell openshellv1; map sandbox sandboxv1; map datamodel datamodelv1; map options optionsv1
rm -rf gen && mkdir -p gen
$PROTOC -I proto/openshell --go_out=. --go-grpc_out=. "${M[@]}" proto/openshell/*.proto
echo "generated:"; find gen -name '*.go' | sort
