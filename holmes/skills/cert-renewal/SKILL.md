---
name: cert-renewal
description: CertExpired, CertRenewalStalled or a TRAEFIK DEFAULT CERT on a LAN name — step-ca ACME HTTP-01 renewal is failing for a Traefik on some host.
---
## Goal
Find which Traefik cannot renew which name, and why (DNS on one of the two sides, step-ca down, pki unreachable).

## Workflow
1. From the alert: the `instance` URL and host. In the kaiser Prometheus: `probe_ssl_earliest_cert_expiry{instance="<url>"}` and `probe_success{instance="https://pki.lan"}` (is step-ca itself answering?).
2. `host_logs <host> <traefik-lan container> 100` and look for `acme` / `Unable to obtain ACME certificate` / `NXDOMAIN`: step-ca validates HTTP-01 from pki through pfSense, so the name must exist in Technitium AND as a pfSense host override.
3. `host_uptime pki` and `host_compose_ps pki cn-pki` if step-ca looks down.

## Synthesize Findings
Name the Traefik, the hostname it fails to renew, and the ACME error line.

## Recommended Remediation Steps
A missing DNS record, a pfSense override or a step-ca outage all need a human (the agent has no DNS or pfSense verbs). A Traefik that logged a transient failure and now has a valid certificate needs nothing.
