#!/usr/bin/env bash
# Gateway-wide settings the RL design depends on.
set -euo pipefail
# Agents may propose rules; a human (gated by rl-interceptor) approves them.
openshell settings set --global --key agent_policy_proposals_enabled --value true --yes
openshell settings set --global --key proposal_approval_mode --value manual --yes
# OCSF JSONL for rl-enrich.
openshell settings set --global --key ocsf_json_enabled --value true --yes
openshell settings set --global --key ocsf_schema_version --value "1.3" --yes
# Confirm RL extensions negotiated.
openshell gateway info
