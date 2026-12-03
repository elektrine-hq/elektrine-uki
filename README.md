# Measured Boot UKI (`deploy/uki/`)

Builds a **sealed, immutable** Unified Kernel Image (`elektrine-<profile>.efi`)
containing a Debian 13 (`trixie`) RAM-only compressed `squashfs` root
filesystem for AMD SEV-SNP Measured Boot. Eliminating Docker from the MX image
keeps total RAM usage around `~750–850 MiB` so everything fits comfortably on a
`1.8 GiB` SEV-SNP VPS.

## Tamper-Resistance & Rootfs Layout (Operator Zero-Trust)

Once booted under AMD SEV-SNP Measured Boot, the operator has no shell, SSH,
`sudo`, or post-boot executable update channel into the running guest. Code
changes require building and rebooting into a new UKI with a new hardware
launch measurement (`sev_snp_measurement`).

- **No interactive login or debug shells:** `openssh-server`, `sudo`,
  `cloud-init`, `netplan.io`, and `linuxuser` are excluded from the rootfs;
  `root` is locked (`/usr/sbin/nologin`); `getty@`, `serial-getty@`,
  `console-getty`, `debug-shell`, `emergency`, and `rescue` units are masked;
  TCP port `22` is closed in `nftables`.
- **No post-boot binary updates:** `elektrine-pull-agent` is excluded. All
  daemons (`mta-inbound`, `mta-outbound`, `monarch`, `kt-witness`, `maid-node`,
  `netbird`) execute strictly from the read-only measured `squashfs`
  (`/usr/local/bin/*`, `/usr/bin/netbird`).
- **Kernel lockdown & `noexec` RAM overlays:** Kernel cmdline enforces
  `lockdown=confidentiality module.sig_enforce=1 systemd.debug_shell=0 init_on_alloc=1 slab_nomerge oops=panic panic=10`
  plus `kernel.kexec_load_disabled=1` and `kernel.sysrq=0`. Stage-1 `/init`
  mounts `/` strictly read-only (`ro` `squashfs`, satisfying
  `readonly_root=true`) and mounts writable RAM overlays (`/etc`, `/opt`,
  `/var`) and `/tmp` with `noexec,nosuid,nodev`.
- **Verifiable manifest:** `elektrine-<profile>.manifest.json` records
  `sealed: true`, `lockdown`, `cmdline`, every installed Debian package
  (`packages`), and SHA-256 digests of all measured service binaries
  (`binaries`).

## Profiles

- `mx` — Measured RAM OS running all MX host services directly as hardened
  `systemd` units (no Docker daemon/shims/overlay2 tmpfs):
  - `elektrine-mta-inbound.service` + `elektrine-mta-outbound.service`
    (with `ELEKTRINE_HTTP_REQUIRE_HMAC=1`)
  - `elektrine-rspamd.service`
  - `elektrine-monarch.service` (isolated in RAM with
    `ELEKTRINE_HTTP_REQUIRE_HMAC=1` and `MONARCH_ADMIN_ALLOW_NETBIRD_MESH=1`
    for authenticated NetBird mesh unseal)
  - `elektrine-kt-witness.service`
  - `elektrine-maid-agent.service` (`maid-node`, pinned to `RAM_ONLY=true`)
  - `netbird.service` (`v0.84.1`)
  - `elektrine-cert-sync.timer` (public TLS leaf/chain refresh only, validated
    against the local key's SPKI and `*.elektrine.com` SAN)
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

Or in Forgejo CI: [`.forgejo/workflows/uki.yml`](../../.forgejo/workflows/uki.yml) automatically tests the sealed UKI policy, builds `elektrine-mx.efi`, verifies the generated manifest (`sealed`, `lockdown`, forbidden packages), and publishes whenever pushes to `main` modify `elektrine-mta/`, `deploy/uki/`, `scripts/deploy/sync_mx_cert.sh`, or `scripts/maid/elektrine-maid-agent.service`. It can also be triggered manually via `workflow_dispatch` on `main` with `uki_profile=mx` (or `maid-node`). Artifacts are uploaded to Forgejo Generic Packages under `elektrine-uki` and, when `MTA_OSS_GITHUB_APP_PRIVATE_KEY` is configured, `deploy/uki/` is mirrored to [`elektrine-hq/elektrine-uki`](https://github.com/elektrine-hq/elektrine-uki) and UKI artifacts are published to [`elektrine-hq/elektrine-uki/releases`](https://github.com/elektrine-hq/elektrine-uki/releases).

## How Disk State Is Isolated

After waiting briefly for udev (`udevadm settle`), [`elektrine-uki-mount-data.sh`](scripts/elektrine-uki-mount-data.sh)
probes `ELEKTRINE_DATA_DEV`, the `elektrine-data` label, or `ext4` partitions
(`/dev/vda2`/`vda1`/`sda2`/`sda1`/`nvme0n1p2`), mounts the partition
`ro,noexec,nosuid,nodev`, copies strictly sanitized config and state into the
`noexec` RAM overlays, and unmounts before services start:

- Per-service allowlisted `KEY=VALUE` env files (rejecting symlinks, shell
  metacharacters, loader/proxy/TLS/log/path override variables, and any
  `CONTROL_PLANE_URL` / `PHOENIX_BASE_URL` / `MTA_WEBHOOK_URL` outside
  `https://(api.)?elektrine.com` or NetBird CGNAT `100.64.0.0/10`):
  - `/etc/elektrine-maid-agent.env`
  - `/etc/elektrine-maid-credentials.env` (`SERVER_ID`, `API_KEY`)
  - `/opt/elektrine-mta/mta.env`
  - `/opt/elektrine-monarch/monarch.env`
  - `/etc/elektrine-kt-witness.env`
- `nftables` rules, binaries, and systemd units come strictly from the measured
  `squashfs` image.
- Regular files only (no symlinks):
  - `/opt/elektrine/certs/` (`0644`, `*.key.pem` `0600`, `root:root`)
  - `/opt/elektrine-mta/dkim/` → `/etc/elektrine/legacy-dkim/` (`0640`, `10001:10001`)
  - `/var/lib/elektrine/dkim/` (with automatic first-boot fallback from
    `/var/lib/docker/volumes/elektrine-mta-mx_elektrine_mta_dkim/_data`) (`0600`, `10001:10001`)
  - `/var/lib/kt-witness/` (`0600`, `10001:10001`)
  - `/var/lib/netbird/` (`0600`, `root:root`) and `/etc/netbird/` (`0644`, `root:root`)
- Validated network settings imported safely from disk by [`import_disk_network.py`](scripts/import_disk_network.py) (checking `/etc/systemd/network/`, `/etc/netplan/`, and `/etc/network/interfaces*` while stripping any shell hooks or untrusted directives) into `systemd-networkd`, with a `99-elektrine-dhcp.network` DHCP/SLAAC fallback, `systemd-resolved`, and `net.ifnames=0` (`eth0`) on the kernel cmdline.

## Pre-Cutover Prep & Cutover Steps (`mx-bg.elektrine.com`)

1. Before rebooting into `elektrine-mx.efi`:
   - Export `elektrine-kt-witness` env vars from the running container to
     `/etc/elektrine-kt-witness.env` on `/dev/sda1`:

     ```sh
     docker inspect elektrine-kt-witness --format '{{range .Config.Env}}{{println .}}{{end}}' \
       | grep -E '^KT_WITNESS_' | sudo tee /etc/elektrine-kt-witness.env >/dev/null \
       && sudo chmod 0600 /etc/elektrine-kt-witness.env
     ```

   - Ensure `/opt/elektrine-monarch/monarch.env` sets a dedicated
     `MONARCH_ADMIN_API_KEY` (distinct from `MONARCH_ORACLE_API_KEY`) so you
     can unseal Monarch over NetBird after SSH is gone.
2. Compute the expected launch digest with `sev-snp-measure` against your built
   `.efi` and the provider's OVMF firmware.
3. Upload `elektrine-mx.efi` to `mx.elektrine.com` and reboot into Measured
   Boot.
4. Re-unseal Monarch Node 1 over NetBird (HMAC-SHA256 + single-use nonce
   enforced automatically):

   ```sh
   MONARCH_LOCAL_ADDR=<mx-netbird-ip>:18081 \
   MONARCH_ADMIN_API_KEY=<distinct-admin-key> \
     monarch unseal
   ```

5. Add the verified `sev_snp_measurement` digest to
   `apps/elektrine/priv/security/uki_measurements.json` (optionally detach-signing
   it with your canary PGP key via
   `gpg --armor --detach-sign apps/elektrine/priv/security/uki_measurements.json`),
   or override via `SEV_SNP_UKI_MEASUREMENTS=uki-mx-<ver>:<96-hex>` in
   `.env.production`, to display the `Measured Boot UKI` badge linking directly to
   that GitHub Release on `/transparency` and in the attestation JSON feeds
   (`/api/attestations/uki-pins` and `/api/attestations/uki-pins.asc`).
