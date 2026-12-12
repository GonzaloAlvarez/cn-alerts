Investigate this alert and return the JSON verdict.

Alert: {name}
Status: {status} (since {startsAt})
Severity: {severity}
Plane: {plane}
Host label: {host}   Stack: {stack}   Job: {job}   Instance: {instance}
Target host for SSH tools: {ssh_host}

Summary: {summary}

Description (written by the operator, includes what to check):
{description}

Steps: (1) confirm the symptom with the plane's Prometheus (`plane={plane}`); (2) check whether the host rebooted (`host_uptime`) and the stack/container state (`host_compose_ps`, `host_inspect`, `host_logs`); (3) if the symptoms fit one of the five recurring classes, run the matching check (`host_nfs_check`, `host_resolver_check`, `host_netns_check`, `host_unit_status`); (4) look at recent logs in Loki if the cause is still unclear; (5) answer.

Finish with the fenced ```json verdict block described in the output contract.
