# Measured Boot UKI (`deploy/uki/`)

Builds a Unified Kernel Image (`elektrine-<profile>.efi`) containing a Debian 13
(`trixie`) RAM-only compressed `squashfs` root filesystem for AMD SEV-SNP
Measured Boot. Eliminating Docker from the MX image keeps total RAM usage around
`~750–850 MiB` so everything fits comfortably on a `1.8 GiB` SEV-SNP VPS.

## Rootfs Layout (No Docker, `ro` SquashFS + RAM Overlays)

- Stage-1 `/init` (`busybox-static`) loads `loop`, `squashfs`, and `overlay`,
  moves the zstd-15 `rootfs.squashfs` into a dedicated `tmpfs` (`.uki/`), mounts
  `/` strictly read-only (`ro` `squashfs`, satisfying `readonly_root=true` RAM
  attestation checks), mounts writable RAM `overlay` filesystems on `/etc`,
  `/home`, `/opt`, and `/var`, and `switch_root`s into `systemd`.
- Non-runtime packages and large bare-metal drivers (WiFi/GPU/sound/etc.) are
  stripped before packing.

## Profiles

- `mx` — Measured RAM OS running all MX host services directly as hardened
  `systemd` units (no Docker daemon/shims/overlay2 tmpfs):
  - `elektrine-mta-inbound.service` + `elektrine-mta-outbound.service`
  - `elektrine-rspamd.service`
  - `elektrine-monarch.service` (isolated from MTA rolls so shares stay in RAM)
  - `elektrine-kt-witness.service`
  - `elektrine-maid-agent.service` (`maid-node`)
  - `netbird.service` (`v0.84.1`)
  - `elektrine-pull-agent.timer` + `elektrine-cert-sync.timer` (updates
    `/opt/elektrine-mta/bin/mta-{inbound,outbound}` and `/etc/rspamd/` natively
    via `scripts/deploy/mta_deploy.sh --runtime systemd` without touching `/usr`
    or `elektrine-monarch`)
- `maid-node` — Minimal stateless WireGuard exit-node UKI (`maid-node` +
  `nftables`, skips compiling `elektrine-mta`, `kt-witness`, and NetBird).

## Building

Locally (Linux with Docker — `build.sh` builds the profile target and runs
`mmdebstrap` + `mksquashfs` inside a short-lived `--privileged` container before
extracting artifacts with `docker cp`):

```sh
deploy/uki/build.sh --profile mx
```

Outputs `deploy/uki/out/elektrine-mx.efi`, `.efi.sha256`, and `.manifest.json`.

Or in Forgejo CI: [`.forgejo/workflows/uki.yml`](../../.forgejo/workflows/uki.yml) automatically builds and publishes `elektrine-mx.efi` whenever pushes to `main` modify `elektrine-mta/`, `deploy/uki/`, or baked MX deploy scripts / `elektrine-artifact-signing.pub`, and can also be triggered manually via `workflow_dispatch` on `main` with `uki_profile=mx` (or `maid-node`). Artifacts are uploaded to Forgejo Generic Packages under `elektrine-uki` and, when `MTA_OSS_GITHUB_APP_PRIVATE_KEY` is configured, `deploy/uki/` is mirrored to [`elektrine-hq/elektrine-uki`](https://github.com/elektrine-hq/elektrine-uki) and UKI artifacts are published to [`elektrine-hq/elektrine-uki/releases`](https://github.com/elektrine-hq/elektrine-uki/releases).

## How Disk State Is Isolated

After waiting briefly for udev (`udevadm settle`), [`elektrine-uki-mount-data.sh`](scripts/elektrine-uki-mount-data.sh)
probes `ELEKTRINE_DATA_DEV`, the `elektrine-data` label, or `ext4` partitions
(`/dev/vda2`/`vda1`/`sda2`/`sda1`/`nvme0n1p2`), mounts the partition
`ro,noexec,nosuid,nodev`, copies sanitized config and state into the RAM
overlays, and unmounts before services start:

- Allowlisted `KEY=VALUE` env files (rejecting symlinks and shell
  metacharacters):
  - `/etc/elektrine-pull-agent/env`
  - `/etc/elektrine-maid-agent.env`
  - `/etc/elektrine-maid-credentials.env`
  - `/opt/elektrine-mta/mta.env`
  - `/opt/elektrine-monarch/monarch.env`
  - `/etc/elektrine-kt-witness.env` (`KT_WITNESS_*`)
- `/etc/elektrine-pull-agent/signing.pub`, `nftables` rules, binaries, and
  deployer scripts come strictly from the measured `squashfs` image.
- Regular files only (no symlinks):
  - `/opt/elektrine/certs/` (`0644`, `*.key.pem` `0600`, `root:root`)
  - `/opt/elektrine-mta/dkim/` → `/etc/elektrine/legacy-dkim/` (`0640`, `10001:10001`)
  - `/var/lib/elektrine/dkim/` (with automatic first-boot fallback from
    `/var/lib/docker/volumes/elektrine-mta-mx_elektrine_mta_dkim/_data`) (`0600`, `10001:10001`)
  - `/var/lib/kt-witness/` (`0600`, `10001:10001`)
  - `/var/lib/netbird/` (`0600`, `root:root`) and `/etc/netbird/` (`0644`, `root:root`)
  - `/etc/ssh/ssh_host_*` (`ssh-keygen -A` fallback) and `/home/linuxuser/.ssh/authorized_keys`
- Validated network settings imported safely from disk by [`import_disk_network.py`](scripts/import_disk_network.py) (checking `/etc/systemd/network/`, `/etc/netplan/`, and `/etc/network/interfaces*` while stripping any shell hooks or untrusted directives) into `systemd-networkd`, with a `99-elektrine-dhcp.network` DHCP/SLAAC fallback, `systemd-resolved`, and `net.ifnames=0` (`eth0`) on the kernel cmdline.

## Pre-Cutover Prep & Cutover Steps (`mx-bg.elektrine.com`)

1. Before rebooting into `elektrine-mx.efi`, export the `elektrine-kt-witness`
   env vars from the running container to `/etc/elektrine-kt-witness.env` on
   `/dev/sda1` (DKIM, NetBird, Monarch, MTA, Maid, Pull-Agent, and SSH state are
   already on `/dev/sda1`):

   ```sh
   docker inspect elektrine-kt-witness --format '{{range .Config.Env}}{{println .}}{{end}}' \
     | grep -E '^KT_WITNESS_' | sudo tee /etc/elektrine-kt-witness.env >/dev/null \
     && sudo chmod 0600 /etc/elektrine-kt-witness.env
   ```

2. Compute the expected launch digest with `sev-snp-measure` against your built
   `.efi` and the provider's OVMF firmware.
3. Upload `elektrine-mx.efi` to `mx.elektrine.com`, allow the planned reboot,
   confirm `elektrine-rspamd`, `elektrine-mta-outbound`, `elektrine-mta-inbound`,
   `elektrine-monarch`, `elektrine-kt-witness`, `elektrine-maid-agent`, and
   `netbird` are active, and re-unseal Monarch Node 1.
4. Add the verified `sev_snp_measurement` digest to
   `apps/elektrine/priv/security/uki_measurements.json` (optionally detach-signing
   it with your canary PGP key via
   `gpg --armor --detach-sign apps/elektrine/priv/security/uki_measurements.json`),
   or override via `SEV_SNP_UKI_MEASUREMENTS=uki-mx-<ver>:<96-hex>` in
   `.env.production`, to display the `Measured Boot UKI` badge linking directly to
   that GitHub Release on `/transparency` and in the attestation JSON feeds
   (`/api/attestations/uki-pins` and `/api/attestations/uki-pins.asc`).
