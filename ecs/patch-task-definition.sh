#!/usr/bin/env bash
# Patch a downloaded ECS task definition from ecs/container-config.json:
#   1. set environment variables and SSM secret references on the app container
#   2. add (or replace) the sidecar containers, e.g. the Cloudflare tunnel
# Usage: patch-task-definition.sh <task-definition.json> <config.json> <account-id> <region> <app-container-name>
set -euo pipefail

if [ "$#" -ne 5 ]; then
  echo "usage: $0 <task-definition.json> <config.json> <account-id> <region> <app-container-name>" >&2
  exit 2
fi

TASK_DEF="$1"
CONFIG="$2"
ACCOUNT_ID="$3"
REGION="$4"
APP="$5"

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

jq --arg acct "$ACCOUNT_ID" --arg region "$REGION" --arg app "$APP" --slurpfile cfg "$CONFIG" '
  def ssm_arn: "arn:aws:ssm:\($region):\($acct):parameter\(.parameterName)";
  def to_secrets: map({ name: .name, valueFrom: ssm_arn });

  ($cfg[0].sidecars // []) as $sidecars
  | ($sidecars | map(.name)) as $sidecarNames
  | (.containerDefinitions[] | select(.name == $app) | .logConfiguration) as $log
  | .containerDefinitions |= (
      map(
        if .name == $app then
          .environment = $cfg[0].environment
          | .secrets = ($cfg[0].secrets | to_secrets)
        else . end
      )
      # drop any earlier copy of a sidecar so re-deploys never duplicate it
      | map(select(.name as $n | ($sidecarNames | index($n)) == null))
      + ($sidecars | map(
          . as $sc
          | {
              name: $sc.name,
              image: $sc.image,
              essential: ($sc.essential // true),
              command: ($sc.command // []),
              secrets: (($sc.secrets // []) | to_secrets),
              logConfiguration: ($log | .options["awslogs-stream-prefix"] = $sc.name)
            }
        ))
    )
' "$TASK_DEF" > "$TMP"

mv "$TMP" "$TASK_DEF"
trap - EXIT
