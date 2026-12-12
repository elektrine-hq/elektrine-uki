# elektrine-uki

Reproducible build definitions, standalone verifier (`./reproduce.sh`), and
release artifacts for Elektrine's immutable, RAM-only Measured Boot Unified
Kernel Images (`elektrine-<profile>.efi`) targeting AMD SEV-SNP confidential
VMs.

Each image boots a compressed read-only Debian 13 (`trixie`) SquashFS directly
from the measured `.efi` binary with no persistent writable root filesystem.

## Public source repositories

The UKI binaries are compiled from four public repositories:

- **UKI builder & policy:** [`elektrine-hq/elektrine-uki`](https://github.com/elektrine-hq/elektrine-uki) (this repository, including `vendor-context/` templates and `servury_measured_releases.json`)
- **Mail, Monarch, Edge & `uki-seal`:** [`elektrine-hq/elektrine-mta`](https://github.com/elektrine-hq/elektrine-mta)
- **WireGuard VPN exit agent:** [`elektrine-hq/maid-node`](https://github.com/elektrine-hq/maid-node)
- **Key Transparency C2SP witness (`kt-witness`):** [`elektrine-hq/elektrine-suite`](https://github.com/elektrine-hq/elektrine-suite)

## Security model

- **Read-only kernel & rootfs:** Boots with `lockdown=confidentiality`,
  `module.sig_enforce=1`, `init_on_alloc=1`, `slab_nomerge`, `oops=panic`,
  `random.trust_bootloader=off`, `random.trust_cpu=on`, `kexec` and SysRq
  disabled, a read-only `squashfs` root, and `noexec,nosuid,nodev` RAM overlays
  for runtime state.
- **Authenticated time (NTS) & signed edge config:** Runs client-only `chrony`
  (`port 0`, `cmdport 0`, local Unix socket `/run/chrony/chronyd.sock`, RAM-only
  `/run/chrony`) strictly over TLS-authenticated Network Time Security (NTS)
  across independent European time authorities (`minsources 2`), ordered before
  critical daemons via a bounded `elektrine-nts-sync.service` (`chronyc waitsync`),
  so a hostile hypervisor cannot skew guest wall-clock time via KVM clock/RTC.
  `uki-seal` also enforces a minimum safe epoch floor on bootstrap envelopes and
  manifests against virtual-RTC rollback. `elektrine-edge` enforces
  `EDGE_PRODUCTION=1` and `EDGE_REQUIRE_SIGNED_CONFIG=true` against the pinned
  control-plane Ed25519 key (cannot be disabled from disk env files).
- **No remote shell, interpreter, or pull-updater:** `openssh-server`, `sudo`,
  `cloud-init`, `netplan.io`, `python3`, `python3-yaml`, `curl`, `jq`, and
  agent pull-updaters are excluded from all four profiles (`mx`, `edge`,
  `maid-node`, `node`); TCP port `22` is unconditionally closed in `nftables`.
  Boot-time network/WireGuard importers, ECH export, ACME DNS-01 hooks,
  attested RAM bootstrap, raw block vault I/O, and dedicated-node helpers live
  in `/usr/local/bin/uki-seal`.
- **Fail-closed SEV-SNP sealing, `/dev/sev-guest` isolation & zero-ext4 raw block vault (`ELKRAW01`):**
  At boot, `elektrine-uki-mount-data` derives a hardware sealing key via
  `/dev/sev-guest` (`VCEK` bound to `GUEST_POLICY | MEASUREMENT | TCB_VERSION`),
  enforcing `POLICY.DEBUG == 0`, `POLICY.MIGRATE_MA == 0`, `VMPL == 0`,
  CVE-2024-56161 TCB floors, and optional `UKI_REQUIRE_SMT_DISABLED=1`.
  Non-attesting daemons (`rspamd`, `caddy`, `monarch`, `elektrine-dns-mirror`,
  `chrony`, `elektrine-nts-sync`) run with `PrivateDevices=true` and
  `DevicePolicy=closed` so they cannot see `/dev/sev-guest`, while all attesting
  daemons (`mta-inbound`, `mta-outbound`, `elektrine-edge`, `kt-witness`,
  `maid-node`) install an irreversible cBPF seccomp filter blocking
  `SNP_GET_DERIVED_KEY`. `uki-seal` supports an A/B double-buffered raw block
  vault (`ELKRAW01`) read and written purely in userspace at fixed BLAKE3-verified
  offsets (with raw `ELKMTA01` network metadata re-parsed and canonicalized
  through `import_network` to block `DNS=`, `UseDNS=yes`, virtual interface
  matches, and protected routes) so the guest kernel never mounts an untrusted
  host `ext4` or `isofs` filesystem in Ring 0. Dedicated Compute `node` UKIs
  unconditionally enforce `UKI_FORBID_EXT4_DATA=1` and strip/blacklist `ext4`,
  `isofs`, `udf`, `fat`, `exfat`, and `ntfs3` kernel modules (other profiles can
  also set `UKI_FORBID_EXT4_DATA=1` at build time or `elektrine.forbid_ext4=1`
  on the measured kernel cmdline). Booting without `/dev/sev-guest` fails closed
  (`REFUSED_NO_SEV_GUEST`) with no silent plaintext disk fallback.
- **Hardware-attested RAM bootstrap (`elektrine-uki-bootstrap-v1`):**
  When upgrading to a new UKI launch measurement, the guest generates a
  boot-ephemeral X25519 keypair + 32-byte nonce in mlocked RAM, serves an AMD
  SEV-SNP report binding `SHA-512("elektrine-uki-bootstrap-v1:" || node_id || ":" || nonce || ":" || x25519_pub)`
  behind a temporary drop-all `nftables` guard on TCP `8449`, verifies the
  operator's Ed25519-signed ChaCha20-Poly1305 envelope against the baked
  bootstrap pubkey, and hardware-seals secrets straight from RAM.
- **KT witness anti-rollback protection:** `kt-witness` supports explicit
  per-log tree-size floors (`KT_WITNESS_MIN_TREE_SIZE`), fail-closed startup on
  missing state (`KT_WITNESS_REQUIRE_EXISTING_STATE=1`), and WireGuard-mesh
  peer witness height seeding (`KT_WITNESS_PEER_FLOOR_URLS`) to defeat host
  disk snapshot rollback or deletion amnesia.
- **Pinned reproducible builds:** Both the Debian 13 guest rootfs
  (`UKI_DEBIAN_SNAPSHOT`) and the Debian 12 Docker builder toolchain stages
  (`UKI_BUILDER_DEBIAN_SNAPSHOT` — freezing `systemd-boot-efi`, `busybox-static`,
  `squashfs-tools`, `binutils`, and `build-essential`) pin `snapshot.debian.org`
  and fail closed by default.

## Trust boundary (what SEV-SNP UKIs prove and what they do not)

- **Protected against:** A compromised or coerced hosting provider / hypervisor
  inspecting encrypted guest RAM, modifying the kernel or userspace binaries on
  disk, booting a debug/migratable VM, or unsealing disk vaults under a
  different launch measurement.
- **Not eliminated by UKI measurement alone:**
  - Running daemons still receive dynamic runtime config/state from Elektrine's
    central control plane (edge site routing, WireGuard peer lists, DKIM sync)
    and operator-supplied Monarch unseal shares. `elektrine-edge` enforces
    Ed25519 config signatures and every unique signed edge config revision hash
    is permanently anchored in Key Transparency (`edge_config_published`), just
    like UKI pin changes on [`/transparency`](https://elektrine.com/transparency).
  - AMD EPYC Milan hosts on Servury currently launch with `POLICY.SMT=1`
    (`0x30000`) and without Genoa/Turin ciphertext hiding; `SEV_SNP_REQUIRE_SMT_DISABLED`
    and `UKI_REQUIRE_SMT_DISABLED` are ready once `SMT=0` / Genoa / Turin
    profiles are available.

## Profiles

All four profiles are universal (NIC-agnostic firewalls, zero hardcoded server
IPs or hostnames, dynamic MX TLS cert resolution and WireGuard-peer firewall
sets derived from the hardware-sealed runtime config):

- **`mx`** — Mail relay, threshold oracle, and KT witness host (`mta-inbound`,
  `mta-outbound`, `rspamd`, `monarch`, `kt-witness`, `maid-node`, `uki-seal`).
  Populates KT witness allow and SMTP rate-exempt `nftables` sets dynamically
  from sealed `wg-mesh` peer endpoints plus optional `KT_WITNESS_ALLOW_CIDRS` /
  `SMTP_RATE_EXEMPT_CIDRS`.
- **`edge`** — Confidential Edge & RFC 9458 OHTTP gateway (`elektrine-edge`,
  Caddy with TLS 1.3 RFC 9460 ECH via `{$EDGE_ECH_PUBLIC_NAME:ech.elektrine.com}`
  and RAM-only ACME, `monarch`, `kt-witness`, `elektrine-dns-mirror`, `uki-seal`).
- **`maid-node`** — Minimal stateless WireGuard exit-node image (`maid-node`,
  `uki-seal`, dedicated WireGuard-only `nftables` guard blocking TCP 22 and 25).
- **`node`** — Unified multi-role AMD SEV-SNP Elektrine Compute image
  (`elektrine-node.efi`) activating only roles verified against the hardware-bound
  `role_mask_digest` (`elektrine-node-roles-v1:<sorted_roles>:rspamd=<bool>`).

## Independently reproducing and verifying a release

Requires Linux with Docker (`docker buildx` / BuildKit), `git`, and `python3`:

```sh
git clone https://github.com/elektrine-hq/elektrine-uki.git
cd elektrine-uki

# Download the published manifest (and .efi / .efi.sha256) from GitHub Releases, then run:
./reproduce.sh --manifest /path/to/elektrine-mx.manifest.json
```

`./reproduce.sh` fetches the sibling public repos (`elektrine-mta`,
`maid-node`, `elektrine-suite`), combines them with `vendor-context/`, builds
the UKI using the exact pinned `debian_snapshot` and `builder_debian_snapshot`
from the manifest, and verifies the rebuilt `elektrine-<profile>.efi` SHA-256
against the published release.

To reproduce a release built with a baked bootstrap public key
(`bootstrap_pubkey_sha256` present in `.manifest.json`), pass Elektrine's
published Ed25519 bootstrap public key:

```sh
UKI_BOOTSTRAP_PUBKEY=263252ff52c0e351bf0c0750ee0a4aeb859e2b52190baca128fbb73fed244199 \
  ./reproduce.sh --manifest /path/to/elektrine-mx.manifest.json
```

Then recompute the expected AMD SEV-SNP launch digest against the reproducibly
built OVMF firmware (`ovmf_sha256` recorded in `.manifest.json` and
`vendor-context/apps/elektrine/priv/security/servury_measured_releases.json`)
using the `sev_snp_measure_cmd` in `.manifest.json`, and compare against:

- **Reproducible OVMF firmware builds (both providers):**
  - **Servury Blackbox (`edge` / `node`):** [`servury.com/docs/guides/measured-boot/#rebuild`](https://servury.com/docs/guides/measured-boot/#rebuild) (source tree `https://servury.com/downloads/blackbox/2026.12.1/blackbox-images-2026.12.1.tar.gz`, upstream `tianocore/edk2` tag `edk2-stable202505`)
  - **VPS.BG (`mx` / `sof-bg-01` / `witness-bg`):** [`github.com/vpsbg/ovmf-measured-boot`](https://github.com/vpsbg/ovmf-measured-boot)
- **Signed UKI pin feed:** `https://elektrine.com/api/attestations/uki-pins`
  (`.asc` OpenPGP and `.mldsa65.sig` ML-DSA-65 detached signatures)
- **Live attestations & permanent event log:** `https://elektrine.com/transparency`
  (or no-JS `https://elektrine.com/lite/transparency`)

### Optional environment variables

- `UKI_DEBIAN_SNAPSHOT` — Pin Debian 13 (`trixie`) rootfs packages to a
  `snapshot.debian.org` timestamp (strict fail-closed by default via
  `UKI_DEBIAN_SNAPSHOT_STRICT=1`).
- `UKI_BUILDER_DEBIAN_SNAPSHOT` — Pin Debian 12 (`bookworm`) Docker builder
  packages (`systemd-boot-efi`, `busybox-static`, `squashfs-tools`,
  `build-essential`) to a `snapshot.debian.org` timestamp (strict fail-closed
  by default via `UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT=1`).
- `UKI_BOOTSTRAP_PUBKEY` — Bake an Ed25519 public key into the UKI to enforce
  signed hardware-attested RAM bootstrap envelopes.
- `UKI_FORBID_EXT4_DATA` — Set to `1` to disable legacy `ext4`/`isofs` mounts
  and strip/blacklist untrusted host block filesystem kernel modules (always `1`
  for `node` profile).
- `ELEKTRINE_MTA_REF` / `ELEKTRINE_MAID_REF` / `ELEKTRINE_SUITE_REF` — Override
  Git refs for the sibling public repositories during `./reproduce.sh`.
