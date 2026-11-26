#!/bin/sh
# Records the raw JSON an agent sends to a hook, so you can compare it with the
# payload shape scainer assumes. Allows every action.
#
# Usage in an agent's hook config:  /abs/path/scripts/capture-hook.sh <agent>
#   <agent> is one of: claude | codex | cursor
#
# WARNING: the log holds whatever you type into the agent. Use test content
# only, and delete the log when done. Default log: ~/scainer-hook-capture.log
# Override with SCAINER_CAPTURE_LOG.

agent="${1:-unknown}"
log="${SCAINER_CAPTURE_LOG:-$HOME/scainer-hook-capture.log}"

payload="$(cat)"
{
  printf '=== %s agent=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$agent"
  printf '%s\n' "$payload"
} >>"$log"

# Cursor permission hooks block on invalid JSON, so reply with a valid allow
# that covers both reply styles. Other agents need no output.
if [ "$agent" = "cursor" ]; then
  printf '{"permission":"allow","continue":true}\n'
fi
exit 0
