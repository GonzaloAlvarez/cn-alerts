An alert storm is in progress: {count} alerts started within {window_min} minutes. Find the COMMON cause (a power outage, a host reboot, the NAS, DNS, the tailnet) rather than investigating each alert. Return ONE JSON verdict for the group.

Alerts (name — host/plane — stack — since):
{alert_list}

Steps: (1) `host_uptime` on the hosts involved (reboots?); (2) `host_units` and `host_nfs_check` / `host_resolver_check` on any host that rebooted; (3) check the NAS and DNS probes in Prometheus (`probe_success`, `up{{job="raidnas-snmp"}}`); (4) answer with the shared cause and the list of things still broken.

Finish with the fenced ```json verdict block described in the output contract.
