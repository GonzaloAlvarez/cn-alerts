---
name: empty-resolver-snapshot
description: After a power-loss reboot containers snapshotted an empty resolver (NO EXTERNAL NAMESERVERS) and every external DNS lookup fails; also containers stuck in Exited (255).
---
## Goal
Identify containers that started before the host had its DHCP lease and therefore cannot resolve anything (symptoms: backups failing, OIDC login errors, image pulls failing, "SERVFAIL"/"Temporary failure in name resolution" in logs) — for as long as they live.

## Workflow
1. `host_uptime <host>` and, if it rebooted, `host_resolver_check <host>`: lists the containers whose resolv.conf carries the marker and those in Exited (255).
2. Cross-check with `host_logs <host> <container> 50` for resolution errors.
3. Known: neptune, vulcan and cerberus carry a docker.service network-wait guard; kaiser, pki, passwords, infra and homeiot do not, so a reboot there can still produce this.

## Synthesize Findings
Name the containers and the evidence (the marker, the log lines). Containers that bind the host IP and failed to start show as Exited (255) and are never retried by Docker.

## Recommended Remediation Steps
`recreate <stack> <service…>` for each victim (a restart is not enough: the resolv.conf snapshot survives it).
