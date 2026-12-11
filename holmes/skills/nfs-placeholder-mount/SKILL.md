---
name: nfs-placeholder-mount
description: After a reboot a container that uses the Synology NFS export started before the mount and is bound to an empty local placeholder (kaiser and neptune; media, roms, books, paperless, immich, qbittorrent).
---
## Goal
Find every container that sees a local filesystem where it expects NFS, before any application scans the empty tree and "removes" its library.

## Workflow
1. `host_uptime <host>` — this class only happens after a boot.
2. `host_nfs_check <host>`: the host mount must show `nfs`/`nfs4` on `/home/gonzalo/docker/data/nfs`; every listed container must show `nfs` for its data paths. `ext2`, `ext3`, `ext4` or `overlay` inside a container = placeholder.
3. If the host mount itself is missing or failed: `host_unit_status <host> home-gonzalo-docker-data-nfs.mount` and `host_journal <host> home-gonzalo-docker-data-nfs.mount 50` (neptune has hit `requested NFS version or transport protocol is not supported` when the NAS's rpcbind answered before nfsd).
4. `host_units <host>`: NFS-gated boot units (`docker-compose@cn-media` etc.) stay inactive by design while the mount is missing; the containers you see were started by Docker's own restart policy.
5. Check `resilience_nfs_gate_ok` in the plane's Prometheus for the stacks involved.

## Synthesize Findings
List the affected containers with the filesystem type seen inside each, and whether the host mount is healthy. Mention explicitly if an application that scans libraries (Jellyfin, Immich, RomM, Calibre) is among them — that is the urgent part.

## Recommended Remediation Steps
Host mount failed → `restart-mount home-gonzalo-docker-data-nfs.mount`, then the containers. Containers on a placeholder with a healthy host mount → `recreate <stack> <service…>` (never a plain restart). Then `start-unit docker-compose@<stack>` for the gated unit.
