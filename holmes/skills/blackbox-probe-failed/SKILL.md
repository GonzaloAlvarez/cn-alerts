---
name: blackbox-probe-failed
description: Investigate BlackboxProbeFailed, TailnetIngressProbeFailed or K8sIngressProbeFailed — an HTTP(S) probe of a service URL is failing.
---
## Goal
Decide whether the service behind the URL is down, the ingress in front of it is broken (certificate, DNS, Traefik), or only the probe path is affected.

## Workflow
1. Read the failing `instance` URL from the alert and query the plane's Prometheus for `probe_success{instance="<url>"}` and `probe_http_status_code{instance="<url>"}` over the last hour: is it 0 continuously or flapping? Was there a reboot (`host_uptime` on the serving host)?
2. Identify the serving host and stack from the URL: `*.kaiser.lan` and most `*.lab.gn.al` → kaiser; `*.neptune.lan`, photos/outline/auth/sync → neptune; gitlab → vulcan; nvr → cerberus; passwords → passwords; homeiot → homeiot; scan.print.lan → printer; `*.k8s.lan` → the cluster (no SSH; say so).
3. `host_compose_ps <host> <stack>` and `host_inspect` of the app container: is it running and healthy? `host_logs` for the last 100 lines.
4. If the container is fine, suspect the ingress: `probe_ssl_earliest_cert_expiry{instance="<url>"}` (0 or past = `TRAEFIK DEFAULT CERT`, i.e. step-ca HTTP-01 failed → DNS record missing in Technitium or pfSense); `host_logs <host> <traefik container> 100` for ACME errors.
5. If the host rebooted, run the three reboot checks: `host_nfs_check`, `host_resolver_check`, `host_netns_check <stack>`.

## Synthesize Findings
State which layer failed (app / container / ingress / certificate / DNS / host) with the tool output that proves it. A probe that fails only from one plane while the other plane's probe of the same service succeeds points at the probe path (tailnet route, Consul registration), not the app.

## Recommended Remediation Steps
Container unhealthy or bound to a placeholder/empty resolver → `recreate <stack> <service>`. Dependents on a dead sidecar namespace → the watchdog recreates them; if not, `recreate`. Certificate/DNS problems and anything on the cluster → needs a human.
