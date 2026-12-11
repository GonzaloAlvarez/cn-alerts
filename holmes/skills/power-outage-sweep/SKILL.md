---
name: power-outage-sweep
description: Many alerts at once across hosts and planes — a power outage or network event. Find the common cause and the hosts that did not self-heal.
---
## Goal
One verdict for the storm: what happened, which hosts rebooted, what still needs attention.

## Workflow
1. `host_uptime` on kaiser, neptune, vulcan, pki, cerberus (passwords, infra, homeiot, printer if alerts name them): boot times within minutes of each other = power loss.
2. For every rebooted host: `host_units`, `host_nfs_check` (kaiser, neptune), `host_resolver_check`, and `host_netns_check` for stacks named in the alerts.
3. Prometheus: `probe_success == 0` and `up == 0` right now on both planes — what is still down after the reboot settled (10 minutes)?
4. Known slow self-healers: the raidnas (NAS) takes minutes; printer.lan (a NUC on Wi-Fi) has stayed down after outages twice (power button needed); infra's Mullvad tunnel sometimes comes back without a handshake (ts-mullvad restart loop).

## Synthesize Findings
Group the alerts by host, say which already recovered, and list the remaining broken things with the check that proves each.

## Recommended Remediation Steps
Per host: placeholder-bound or resolver-snapshot containers → `recreate`; failed units → `reset-failed` + `start-unit`; missing NFS mount → `restart-mount`. Hosts that did not come back → needs a human.
