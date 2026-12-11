---
name: prometheus-target-down
description: Investigate PrometheusTargetDown / CerberusLanScrapeDown / *Down alerts — a metrics endpoint stopped answering.
---
## Goal
Tell apart "the service is down", "only its exporter/metrics port is down" and "the scrape path changed" (container recreated with another address, sidecar namespace drift, UFW).

## Workflow
1. Note `job`, `instance`, `host`, `stack` from the alert. Query the plane's Prometheus: `up{job="<job>"}` over 2 hours — one target or all targets of that host? All targets of one host down = the host or its network path; one job down = that container/exporter.
2. `host_uptime <host>`: a recent boot explains a lot. `host_units <host>`: did the stack's boot unit fail?
3. `host_compose_ps <host> <stack>` and `host_inspect <host> <container>`: status, health, RestartCount, NetworkMode. A dependent whose NetworkMode points at a container id that is not the running sidecar = namespace drift (`host_netns_check <host> <stack>`).
4. `host_logs <host> <container> 100` for crash loops.
5. On the vps plane, the `instance` is `<node>.ts.gn.al:<port>`: if the whole node is unreachable, check the sidecar container (`ts-<name>`) itself.

## Synthesize Findings
Say whether the application is actually affected (compare with the service's probe `probe_success`) or only its metrics. Name the container and the exact state you saw.

## Recommended Remediation Steps
Crash loop or placeholder/resolver victim → `recreate <stack> <service>`. Failed boot unit → `reset-failed docker-compose@<stack>` then `start-unit docker-compose@<stack>`. Host unreachable → needs a human (power, network).
