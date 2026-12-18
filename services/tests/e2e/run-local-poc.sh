#!/bin/sh
# Synthetic local demo. No gateway, cluster, product credentials, or live data.
set -eu

cd "$(dirname "$0")/../.."
go test -count=1 -v \
  -run '^(TestLocalRLProductPOC|TestLocalRLProductPOCUnavailable|TestLocalInspectGRPCPOC|TestResponsePilotLimits|TestResponsePilotEvidence|TestResponsePilotExclusions|TestCreateSandboxRequiresApprovedDigest|TestUpdateConfigGuards|TestFlagProposalsNotesAllFlaggedHosts|TestIndicatorsExtractsHashesHosts|TestEnrichSkipsPrivateIndicators|TestRevokeCallsWebhook|TestInsightEvidence|TestIntelligenceRedirectTransport)$' \
  ./tests/e2e ./cmd/rl-inspect ./cmd/rl-interceptor ./cmd/rl-enrich ./internal/rlclient
