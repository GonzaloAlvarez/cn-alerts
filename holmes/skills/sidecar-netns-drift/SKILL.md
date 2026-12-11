---
name: sidecar-netns-drift
description: A Tailscale sidecar (ts-<name>) restarted and its dependents kept the dead network namespace; they have tailscale0 but reach nothing.
---
## Goal
Confirm drift and whether the stack's watchdog is repairing it.

## Workflow
1. `host_netns_check <host> <stack>`: dependents whose NetworkMode container id differs from the running sidecar's id are drifted.
2. `host_inspect <host> <stack>-ts-<name>-watchdog-1` and its last logs (`host_logs … 50`): a healthy watchdog recreates drifted dependents after three polls (~30 s). If it logs "recreate FAILED" or is not running, that is the finding.
3. The sidecar restarted because of an image update (Watchtower), a healthcheck failure or a host reboot: `host_logs <host> <stack>-ts-<name>-1 50`.

## Synthesize Findings
List drifted dependents, the sidecar id they point at vs the live one, and the watchdog state.

## Recommended Remediation Steps
Watchdog down or failing → `recreate <stack> <dependents…>` (the sidecar itself stays), then `recreate <stack> ts-<name>-watchdog`.
