# Measured Boot UKI (`deploy/uki/`)

Builds a **sealed, immutable** Unified Kernel Image (`elektrine-<profile>.efi`)
containing a Debian 13 (`trixie`) RAM-only compressed `squashfs` root
filesystem for AMD SEV-SNP Measured Boot. Eliminating Docker from the MX image
keeps total RAM usage around `~750–850 MiB` so everything fits comfortably on a
`1.8 GiB` SEV-SNP VPS.

## Tamper-Resistance & Rootfs Layout (Operator Zero-Trust)

Once booted under AMD SEV-SNP Measured Boot, the operator has no shell, SSH,
`sudo`, mesh control-plane agent, or post-boot executable update channel into
the running guest. Code changes require building and rebooting into a new UKI
with a new hardware launch measurement (`sev_snp_measurement`).

- **No interactive login or debug shells:** `openssh-server`, `sudo`,
  `cloud-init`, `netplan.io`, and `linuxuser` are excluded from the rootfs;
  `root` is locked (`/usr/sbin/nologin`); `getty@`, `serial-getty@`,
  `console-getty`, `debug-shell`, `emergency`, and `rescue` units are masked;
  TCP port `22` is closed in `nftables`.
- **No post-boot binary updates & no NetBird control plane inside the UKI:**
  `elektrine-pull-agent` and `netbird` are excluded (`no_netbird=true`). All
  daemons (`mta-inbound`, `mta-outbound`, `monarch`, `kt-witness`, `maid-node`,
  `uki-seal`) execute strictly from the read-only measured `squashfs`
  (`/usr/local/bin/*`). Server-to-server control and webhook traffic (`main
  server <-> Bulgaria MX`) runs over **static kernel WireGuard (`wg-mesh`)** via
  `systemd-networkd` with pinned peer public keys and RFC 6598 CGNAT IPs
  (`100.64.0.0/10`); NetBird stays on the main host / ops VPS
  (`deploy/netbird-ops/`) solely for staff access to `/pripyat` and SSH.
- **Kernel lockdown & `noexec` RAM overlays:** Kernel cmdline enforces
  `lockdown=confidentiality module.sig_enforce=1 systemd.debug_shell=0 init_on_alloc=1 slab_nomerge oops=panic panic=10`
  plus `kernel.kexec_load_disabled=1` and `kernel.sysrq=0`. Stage-1 `/init`
  mounts `/` strictly read-only (`ro` `squashfs`, satisfying
  `readonly_root=true`) and mounts writable RAM overlays (`/etc`, `/opt`,
  `/var`) and `/tmp` with `noexec,nosuid,nodev`.
- **AMD SEV-SNP hardware-sealed `/dev/sda1` secrets (`sev_snp_sealed_secrets=true`):**
  `/usr/local/bin/uki-seal` binds disk secrets (`/elektrine-sealed-secrets.bin`)
  with XChaCha20-Poly1305 and BLAKE3-keyed KDF to the AMD SEV-SNP hardware root key
  derived via `/dev/sev-guest` `SNP_GET_DERIVED_KEY` (`VCEK` root key,
  `guest_field_select = GUEST_POLICY | MEASUREMENT` (`0x09`), `vmpl = 0`),
  after pre-verifying via `SNP_GET_REPORT` that `POLICY.DEBUG == 0`,
  `POLICY.MIGRATE_MA == 0`, `VMPL == 0`, the launch measurement is non-zero, and
  `REPORTED_TCB` meets the CVE-2024-56161 safe minimum TCB floor for the detected
  AMD EPYC generation (blocking host microcode downgrade attacks before deriving
  any sealing key). On SEV-SNP guests, unsealed plaintext disk secrets are refused
  fail-closed unless an explicit one-time bootstrap marker
  (`/elektrine-uki-seal-bootstrap`) is present. When built with
  `UKI_BOOTSTRAP_PUBKEY` baked into `/etc/elektrine/uki-bootstrap-pubkey.ed25519`
  (`signed_bootstrap_enforced=true`), bootstrap additionally requires an
  offline-signed `/elektrine-uki-bootstrap.sig.json` (`elektrine-uki-bootstrap-v1`)
  covering the exact BLAKE3 digests of every staged secret file, preventing a
  malicious host from deleting `/elektrine-sealed-secrets.bin` and injecting a
  rogue config.
- **Verifiable manifest & reproducible builds:** `elektrine-<profile>.manifest.json`
  records `sealed: true`, `no_netbird: true`, `sev_snp_sealed_secrets: true`,
  `signed_bootstrap_enforced`, `lockdown`, `cmdline`, `vcpu_count`, `vcpu_type`,
  `sev_snp_measure_cmd`, optional `debian_snapshot` (`UKI_DEBIAN_SNAPSHOT` via
  `snapshot.debian.org`) and `ovmf_sha256`, every installed Debian package
  (`packages`), and SHA-256 digests of all measured service binaries (`binaries`).

## Profiles

- `mx` — Measured RAM OS running all MX host services directly as hardened
  `systemd` units (no Docker daemon/shims/overlay2 tmpfs):
  - `elektrine-mta-inbound.service` + `elektrine-mta-outbound.service`
    (with `ELEKTRINE_HTTP_REQUIRE_HMAC=1`)
  - `elektrine-rspamd.service`
  - `elektrine-monarch.service` (isolated in RAM with
    `ELEKTRINE_HTTP_REQUIRE_HMAC=1` and `MONARCH_ADMIN_ALLOW_WG_MESH=1`
    for authenticated static WireGuard CGNAT unseal)
  - `elektrine-kt-witness.service`
  - `elektrine-maid-agent.service` (`maid-node`, pinned to `RAM_ONLY=true`)
  - `systemd-networkd` (`wg-mesh` kernel WireGuard tunnel over UDP `51820`)
  - `elektrine-cert-sync.timer` (public TLS leaf/chain refresh only, validated
    against the local key's SPKI and `*.elektrine.com` SAN)
- `maid-node` — Minimal stateless WireGuard exit-node UKI (`maid-node`,
  `uki-seal`, `nftables`, skips compiling `elektrine-mta` and `kt-witness`).

## Building

Locally (Linux with Docker — `build.sh` builds the profile target and runs
`mmdebstrap` + `mksquashfs` inside a short-lived `--privileged` container before
extracting artifacts with `docker cp`):

```sh
UKI_DEBIAN_SNAPSHOT=20261201T000000Z \
UKI_BOOTSTRAP_PUBKEY="<base64-or-hex-32byte-ed25519-pubkey>" \
  deploy/uki/build.sh --profile mx
```

Outputs `deploy/uki/out/elektrine-mx.efi`, `.efi.sha256`, and `.manifest.json`
(including the exact `sev-snp-measure` command to reproduce `sev_snp_measurement`).

Or in Forgejo CI: [`.forgejo/workflows/uki.yml`](../../.forgejo/workflows/uki.yml) automatically tests the sealed UKI policy, builds `elektrine-mx.efi`, verifies the generated manifest (`sealed`, `no_netbird`, `sev_snp_sealed_secrets`, `lockdown`, forbidden packages), and publishes whenever pushes to `main` modify `elektrine-mta/`, `deploy/uki/`, `scripts/deploy/sync_mx_cert.sh`, or `scripts/maid/elektrine-maid-agent.service`. It can also be triggered manually via `workflow_dispatch` on `main` with `uki_profile=mx` (or `maid-node`). Artifacts are uploaded to Forgejo Generic Packages under `elektrine-uki` and, when `MTA_OSS_GITHUB_APP_PRIVATE_KEY` is configured, `deploy/uki/` is mirrored to [`elektrine-hq/elektrine-uki`](https://github.com/elektrine-hq/elektrine-uki) and UKI artifacts are published to [`elektrine-hq/elektrine-uki/releases`](https://github.com/elektrine-hq/elektrine-uki/releases).

## How Disk State Is Sealed & Isolated

After waiting briefly for udev (`udevadm settle`), [`elektrine-uki-mount-data.sh`](scripts/elektrine-uki-mount-data.sh)
probes `ELEKTRINE_DATA_DEV`, the `elektrine-data` label, or `ext4` partitions
(`/dev/vda2`/`vda1`/`sda2`/`sda1`/`nvme0n1p2`), mounts the partition
`ro,noload,noexec,nosuid,nodev`, and applies the hardware-sealed secret gate:

1. **Sealed vault present (`/elektrine-sealed-secrets.bin`):** Decrypts strictly
   with `/dev/sev-guest` via `/usr/local/bin/uki-seal unseal` into a `0700` RAM
   directory (`noexec,nosuid,nodev`), sanitizes and copies secrets into RAM,
   then wipes the staging directory before services start. If `/dev/sev-guest` is
   missing or decryption fails, boot refuses any plaintext fallback.
2. **One-time bootstrap seal (`/elektrine-uki-seal-bootstrap` present, no vault yet):**
   Stages allowlisted plaintext files in `0700` RAM, remounts the disk partition
   temporarily `rw,noexec,nosuid,nodev`, creates `/elektrine-sealed-secrets.bin`,
   immediately verifies it with a read-back `uki-seal unseal`, shreds all
   allowlisted plaintext secret files and the bootstrap marker (`uki-seal shred`),
   and remounts `ro`. If sealing or verification fails, plaintext files are left
   untouched and boot fails closed.
3. **SEV-SNP host without vault or bootstrap marker:** Fails closed (`REFUSED_UNSEALED_ON_SEV_SNP`)
   without loading plaintext secrets.

Only allowlisted `KEY=VALUE` env files and trees are ever unsealed and loaded:

- Per-service allowlisted `KEY=VALUE` env files (rejecting symlinks, shell
  metacharacters, loader/proxy/TLS/log/path override variables, and any
  `CONTROL_PLANE_URL` / `PHOENIX_BASE_URL` / `MTA_WEBHOOK_URL` outside
  `https://(api.)?elektrine.com` or WireGuard CGNAT `100.64.0.0/10`):
  - `/etc/elektrine-maid-agent.env`
  - `/etc/elektrine-maid-credentials.env` (`SERVER_ID`, `API_KEY`)
  - `/opt/elektrine-mta/mta.env` (`MONARCH_ADMIN_ALLOW_WG_MESH` supported)
  - `/opt/elektrine-monarch/monarch.env` (`MONARCH_ADMIN_ALLOW_WG_MESH` supported)
  - `/etc/elektrine-kt-witness.env`
- Static kernel WireGuard (`/etc/wireguard/wg-mesh.conf`) validated and converted
  by [`import_wireguard.py`](scripts/import_wireguard.py) into `systemd-networkd`
  units (`20-elektrine-wg-mesh.netdev` + `20-elektrine-wg-mesh.network`, key files
  in `/run/elektrine-wg` with mode `0640` `root:systemd-network`, `RequiredForOnline=no`,
  strictly confining `Address` and `AllowedIPs` to `100.64.0.0/10` and blocking hooks).
- Regular files only (no symlinks):
  - `/opt/elektrine/certs/` (`0644`, `*.key.pem` `0600`, `root:root`)
  - `/opt/elektrine-mta/dkim/` -> `/etc/elektrine/legacy-dkim/` (`0640`, `10001:10001`)
  - `/var/lib/elektrine/dkim/` (with automatic bootstrap migration from
    `/var/lib/docker/volumes/elektrine-mta-mx_elektrine_mta_dkim/_data`) (`0600`, `10001:10001`)
  - `/var/lib/kt-witness/` (`0600`, `10001:10001`)
- `nftables` rules, binaries, and systemd units come strictly from the measured `squashfs` image.
- Validated public network settings imported safely from disk (not sealed secrets) by
  [`import_disk_network.py`](scripts/import_disk_network.py) (checking
  `/etc/systemd/network/`, `/etc/netplan/`, and `/etc/network/interfaces*`
  while stripping any shell hooks or untrusted directives) into `systemd-networkd`,
  with a `99-elektrine-dhcp.network` DHCP/SLAAC fallback, `systemd-resolved`,
  and `net.ifnames=0` (`eth0`) on the kernel cmdline.

## Static WireGuard Tunnel Setup (`wg-mesh`)

Generate a keypair on each host (`wg genkey | tee privkey | wg pubkey > pubkey`)
and a shared `wg genpsk`:

1. **Bulgaria MX (`/etc/wireguard/wg-mesh.conf` on `/dev/sda1`, sealed into `/elektrine-sealed-secrets.bin` on first boot):**

   ```ini
   [Interface]
   PrivateKey = <mx-wg-private-key>
   Address = 100.127.250.2/24
   ListenPort = 51820

   [Peer]
   # Main server (Phoenix app/worker/mail)
   PublicKey = <main-server-wg-public-key>
   PresharedKey = <shared-psk>
   AllowedIPs = 100.127.250.1/32
   Endpoint = 95.173.206.45:51823
   PersistentKeepalive = 25

   # Optional pinned staff peer for direct Monarch unseal without SSH
   [Peer]
   PublicKey = <staff-unseal-wg-public-key>
   PresharedKey = <staff-psk>
   AllowedIPs = 100.127.250.10/32
   ```

2. **Main server & `ns2.elektrine.com` (`wg-quick@wg-mesh` via `/etc/wireguard/wg-mesh.conf`, managed by PyInfra `common.py`):**
   Stage `/etc/wireguard/wg-mesh.conf` (`0600`, `root:root`) on `elektrine.com`
   (`100.127.250.1/24` listening on UDP `51823` with `[Peer]` blocks for Bulgaria MX
   `100.127.250.2/32` and `ns2` `100.127.250.3/32` on UDP `51820`) and `ns2.elektrine.com`
   (`100.127.250.3/24` on UDP `51820` with `[Peer]` for main server `100.127.250.1/32`, plus
   optional staff unseal peer). PyInfra enables `wg-quick@wg-mesh` on all hosts
   and `elektrine-monarch.service` on `ns2`, then update Phoenix `.env.production`
   and MX `mta.env` (`MTA_BASE_URL=http://100.127.250.2:18080`,
   `MONARCH_ORACLE_URLS=http://100.127.250.2:18081,http://100.127.250.3:18081,...`,
   `MTA_WEBHOOK_ALLOWED_CIDRS=100.127.250.2/32`, `MTA_WEBHOOK_URL=https://elektrine.com/api/mta/inbound`
   or `http://100.127.250.1:4000/api/mta/inbound`).

## Pre-Cutover Prep, Cutover & UKI Upgrades (`mx-bg.elektrine.com`)

1. Before rebooting into `elektrine-mx.efi` (from an unsealed rescue/maintenance OS with `/dev/sda1` mounted):
   - Export `elektrine-kt-witness` env vars if needed, verify `/opt/elektrine-monarch/monarch.env`
     has a dedicated `MONARCH_ADMIN_API_KEY` (distinct from `MONARCH_ORACLE_API_KEY`) and
     `MONARCH_LISTEN=100.127.250.2:18081`, and write `/etc/wireguard/wg-mesh.conf`.
   - Create the empty one-time bootstrap trigger so the first SEV-SNP boot of the new
     UKI seals `/dev/sda1` secrets and shreds plaintext copies automatically:
     `touch /elektrine-uki-seal-bootstrap && chmod 0600 /elektrine-uki-seal-bootstrap`.
   - For **future UKI upgrades** (which change `MEASUREMENT` and therefore the derived
     `VCEK` sealing key): before rebooting from the old measured OS or during maintenance,
     restore/stage the updated plaintext tree on `/dev/sda1`, remove the old
     `/elektrine-sealed-secrets.bin`, touch `/elektrine-uki-seal-bootstrap`, and reboot into the new UKI.
2. Compute the expected launch digest with `sev-snp-measure` against your built
   `.efi` and the provider's OVMF firmware.
3. Upload `elektrine-mx.efi` to `mx.elektrine.com` and reboot into Measured Boot.
4. Re-unseal Monarch Node 1 over static WireGuard (HMAC-SHA256 + single-use nonce
   enforced automatically):

   ```sh
   MONARCH_LOCAL_ADDR=100.127.250.2:18081 \
   MONARCH_ADMIN_API_KEY=<distinct-admin-key> \
     monarch unseal
   ```

5. Pin and dual-sign the verified `sev_snp_measurement` digest (plus canary,
   `signing_keys.json`, and frontend manifest) using the unified signing script:

   ```sh
   # From a known measurement, local --efi/--ovmf, live API (--uki-from-api), or prod logs (--uki-from-ssh):
   scripts/release/sign_all.sh --uki <96-hex> --uki-tag uki-mx-<ver> --profile mx
   scripts/release/sign_all.sh check
   scripts/release/sign_all.sh verify-live
   ```

   Or override via `SEV_SNP_UKI_MEASUREMENTS=uki-mx-<ver>:<96-hex>` in
   `.env.production` to display the `Measured Boot UKI` badge linking directly to
   that GitHub Release on `/transparency`, `/lite/transparency`, `/maid`,
   `/maid/redeem`, `status.elektrine.com`, and in the attestation JSON feeds
   (`/api/attestations/uki-pins`, `/api/attestations/uki-pins.asc`, and
   `/api/attestations/uki-pins.mldsa65.sig`). If a hardware-verified SEV-SNP host
   boots before its pin is deployed, the app logs a deduplicated warning with the
   exact `sign_all.sh` command and activates the SEV-SNP/UKI badges automatically
   as soon as the pin is added.
