---
name: boot-unit-failed
description: A docker-compose@<stack> systemd boot unit failed or is inactive after a reboot (mount gate, dependency not healthy in time, apk/apt race in an entrypoint).
---
## Goal
Explain why the unit failed and whether the stack is nevertheless running (Docker's restart policy often starts the containers anyway).

## Workflow
1. `host_units <host>` → which units are failed/inactive. `host_unit_status <host> docker-compose@<stack>` and `host_journal <host> docker-compose@<stack> 80`.
2. Typical messages: `dependency ts-<name> failed to start` (sidecar healthcheck not ready in time), `ConditionPathExists`/`RequiresMountsFor` (NFS gate held: see the nfs skill), `cannot assign requested address` (published on the host IP before the DHCP lease).
3. `host_compose_ps <host> <stack>` to see what Docker started on its own.

## Synthesize Findings
Quote the decisive journal line. State whether the application is up despite the failed unit.

## Recommended Remediation Steps
Transient dependency failure with the stack now healthy → `reset-failed docker-compose@<stack>` then `start-unit docker-compose@<stack>` (idempotent `up -d`). Mount gate → fix the mount first (nfs skill).
