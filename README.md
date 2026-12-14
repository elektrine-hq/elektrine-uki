# elektrine-uki

Reproducible build definitions, standalone verifier (`./reproduce.sh`), and
release artifacts for Elektrine's immutable, RAM-only Measured Boot Unified
Kernel Images (`elektrine-<profile>.efi`) targeting AMD SEV-SNP confidential
VMs.

Each image boots a compressed read-only Debian 13 (`trixie`) SquashFS directly
from the measured `.efi` binary with no persistent writable root filesystem.

## Public source repositories

The UKI binaries are compiled from four public repositories:

- **UKI builder & policy:** [`elektrine-hq/elektrine-uki`](https://github.com/elektrine-hq/elektrine-uki) (this repository, including `vendor-context/` templates, `servury_measured_releases.json`, and `vpsbg_measured_releases.json`)
- **Mail, Monarch, Edge & `uki-seal`:** [`elektrine-hq/elektrine-mta`](https://github.com/elektrine-hq/elektrine-mta)
- **WireGuard VPN exit agent:** [`elektrine-hq/maid-node`](https://github.com/elektrine-hq/maid-node)
- **Key Transparency C2SP witness (`kt-witness`):** [`elektrine-hq/elektrine-suite`](https://github.com/elektrine-hq/elektrine-suite)

## Security model

- **Read-only kernel & rootfs:** Boots with `lockdown=confidentiality`,
  `module.sig_enforce=1`, `init_on_alloc=1`, `slab_nomerge`, `oops=panic`,
  `random.trust_bootloader=off`, `random.trust_cpu=on`, `efi=noruntime`,
  `systemd.import_credentials=no`, `systemd.gpt_auto=0`, `kexec` and SysRq
  disabled, untrusted systemd generators (`systemd-debug-generator`,
  `systemd-gpt-auto-generator`, `systemd-import-generator`, etc.) removed,
  `systemd-firstboot.service` and `swap.target` masked, a read-only `squashfs`
  root, and `noexec,nosuid,nodev` RAM overlays for runtime state. This closes
  unmeasured SMBIOS Type 11 / QEMU `fw_cfg` systemd credential injection,
  `SystemdOptions` EFI variable injection, and host-controlled GPT auto-mount
  / swap discovery.
- **Fail-closed authenticated time (NTS) & signed edge config:** Runs client-only `chrony`
  (`port 0`, `cmdport 0`, local Unix socket `/run/chrony/chronyd.sock`, RAM-only
  `/run/chrony`) strictly over TLS-authenticated Network Time Security (NTS)
  across independent European time authorities (`minsources 2`), required
  fail-closed before critical daemons (`kt-witness`, `mta-inbound`,
  `mta-outbound`, `monarch`, `elektrine-edge`, `caddy`, `maid-node`,
  `elektrine-dns-mirror`, `elektrine-node-apps`, `elektrined`, `elektrine-node-bootstrap`) via
  `Requires=elektrine-nts-sync.service` (`chronyc waitsync 0 0.5 0.0 1`),
  so a hostile hypervisor cannot skew guest wall-clock time via KVM clock/RTC
  or bypass NTS by blocking NTP/NTS ports. `uki-seal` also enforces a minimum
  safe epoch floor (`2026-12-01`) on bootstrap envelopes and manifests against
  early-boot virtual-RTC rollback. `elektrine-edge` enforces
  `EDGE_PRODUCTION=1`, `EDGE_REQUIRE_SIGNED_CONFIG=true`, and expiry (`exp`)
  checks on both config bundles and platform wildcard certificate bundles
  against the pinned origin Ed25519 key (cannot be disabled from disk
  env files).
- **No remote shell, interpreter, or pull-updater:** `openssh-server`, `sudo`,
  `cloud-init`, `netplan.io`, `python3`, `python3-yaml`, `curl`, `jq`, and
  agent pull-updaters are excluded from all four profiles (`mx`, `edge`,
  `maid`, `node`); TCP port `22` is unconditionally closed in `nftables`.
  Boot-time network/WireGuard importers, ECH export, ACME DNS-01 hooks,
  attested RAM bootstrap, raw block vault I/O, and dedicated-node helpers live
  in `/usr/local/bin/uki-seal`.
- **Fail-closed SEV-SNP sealing, `/dev/sev-guest` isolation & zero-ext4 raw block vault (`ELKRAW01`):**
  At boot, `elektrine-uki-mount-data` derives a hardware sealing key via
  `/dev/sev-guest` (`VCEK` bound to `GUEST_POLICY | MEASUREMENT | TCB_VERSION`),
  enforcing `POLICY.DEBUG == 0`, `POLICY.MIGRATE_MA == 0`, `VMPL == 0`,
  CVE-2024-56161 TCB floors, and optional `UKI_REQUIRE_SMT_DISABLED=1`.
  Non-attesting daemons (`caddy`, `monarch`, `elektrine-dns-mirror`,
  `elektrine-node-apps`, `elektrined`, `chrony`, `elektrine-nts-sync`) run with `PrivateDevices=true` and
  `DevicePolicy=closed` so they cannot see `/dev/sev-guest`, while all attesting
  daemons (`mta-inbound`, `mta-outbound`, `elektrine-edge`, `kt-witness`,
  `maid-node`) install an irreversible pre-Tokio cBPF seccomp filter blocking
  `SNP_GET_DERIVED_KEY` (failing closed on SEV-SNP hosts if installation fails),
  and `maid-node` isolates sibling service secrets via `ProtectSystem=strict` +
  `InaccessiblePaths=`. `uki-seal` uses an A/B double-buffered raw block
  vault (`ELKRAW01`) read and written purely in userspace at fixed BLAKE3-verified
  offsets (failing closed without half-slot downgrade if the highest intact
  sequence frame fails AEAD authentication, and re-parsing raw `ELKMTA01` network
  metadata through `import_network` to block `DNS=`, `UseDNS=yes` across
  DHCPv4/DHCPv6/RA, virtual interface matches, and protected CIDR routes,
  interface `Address=` hijacks, and gateways, while installing explicit
  `RouteTable=main` routes on `wg-mesh`) so the guest kernel never mounts an
  untrusted host `ext4` or `isofs` filesystem in Ring 0. All UKI profiles
  (`mx`, `edge`, `maid`, `node`) enforce `UKI_FORBID_EXT4_DATA=1` by default,
  strip/blacklist host-channel modules (`qemu_fw_cfg`, `virtiofs`, `9p`,
  `fuse`), and allowlist only `squashfs`, `overlayfs`, `nls`, and in-memory
  `configfs` (required by `tsm.ko` -> `sev-guest.ko` on Linux 6.12+) filesystem
  modules (stripping and blacklisting `ext4`, `isofs`, `udf`, `fat`, `exfat`,
  `ntfs3`, `f2fs`, `btrfs`, `xfs`, `erofs`, `bcachefs`, `nfs`, `cifs`, etc.).
  Booting without `/dev/sev-guest` fails closed (`REFUSED_NO_SEV_GUEST`) with
  no silent plaintext disk fallback.
- **Hardware-attested RAM bootstrap (`elektrine-uki-bootstrap-v1`):**
  When upgrading to a new UKI launch measurement, the guest generates a
  boot-ephemeral X25519 keypair + 32-byte nonce in mlocked RAM, serves an AMD
  SEV-SNP report binding `SHA-512("elektrine-uki-bootstrap-v1:" || node_id || ":" || nonce || ":" || x25519_pub)`
  behind a temporary drop-all `nftables` guard on TCP `8449`, verifies the
  operator's Ed25519-signed ChaCha20-Poly1305 envelope against the baked
  bootstrap pubkey, and hardware-seals secrets straight from RAM.
- **KT witness anti-rollback protection:** `kt-witness` supports explicit
  per-log tree-size floors (`KT_WITNESS_MIN_TREE_SIZE`), fail-closed startup on
  missing state (`KT_WITNESS_REQUIRE_EXISTING_STATE=1`), and retried
  WireGuard-mesh peer witness height seeding (`KT_WITNESS_PEER_FLOOR_URLS`,
  with optional fail-closed `KT_WITNESS_REQUIRE_PEER_FLOOR=1` /
  `--require-peer-floor`) to defeat host disk snapshot rollback or deletion
  amnesia.
- **Pinned reproducible builds:** Both the Debian 13 guest rootfs
  (`UKI_DEBIAN_SNAPSHOT`, fetched over HTTPS from `snapshot.debian.org`) and
  the Debian 12 Docker builder toolchain stages (`UKI_BUILDER_DEBIAN_SNAPSHOT`,
  freezing `systemd-boot-efi`, `busybox-static`, `squashfs-tools`, `binutils`,
  and `build-essential`) pin `snapshot.debian.org` and fail closed by default.
  Provider-supplied kernel command-line suggestions in `ProvisionWorker` are
  restricted to a strict network/console allowlist and can never override
  hardening flags (`lockdown=confidentiality`, `module.sig_enforce=1`,
  `systemd.debug_shell=0`, `systemd.import_credentials=no`,
  `systemd.gpt_auto=0`, `efi=noruntime`, `rdinit=/init`). In production,
  `DEDICATED_NODE_REQUIRE_PINNED_UKI_SHA256` and
  `SEV_SNP_REQUIRE_SIGNED_UKI_PINS` default to `true`, so Dedicated Compute
  nodes refuse unpinned `.sha256` sidecars and `Elektrine.Security.SevSnp`
  verifies bundled `uki_measurements.json` signatures fail-closed before
  trusting UKI measurements.
- **Compiled-Rust `node.env` pre-parse gate (`uki-seal node-verify-env`):**
  Before root bash parses `/run/elektrine/node.env`, `uki-seal node-verify-env`
  validates regular-file status, size limits, allowlisted keys, URL pinning,
  shell metacharacters, roles, and constant-time `NODE_ROLE_MASK_DIGEST`
  matching in compiled Rust.
- **Shell interpreter isolation on network daemons:** Shell-free network-facing
  systemd services (`mta-inbound`, `mta-outbound`, `monarch`, `caddy`,
  `elektrine-dns-mirror`, `elektrine-arblarg-node`, `elektrine-social-pds`,
  `elektrine-ap-relay`, `elektrine-mail-bridge`, and `elektrine-node-control-tls`)
  mask `/bin/sh`, `/bin/dash`, `/bin/bash`, `/usr/bin/perl`, `/usr/bin/awk`,
  and `/usr/bin/mawk` via `InaccessiblePaths=` in addition to `noexec` RAM
  overlays.
- **ELKRAW01 `node-apps-state` anti-rollback & signed live theme pushes:**
  `uki-seal raw-seal` / `raw-unseal` support `--min-seq` and `--seq-file`
  (`/run/elektrine/node-apps-state.seq`), reporting the monotonic vault
  sequence in signed boot attestations and heartbeats so the control plane
  tracks the high-water sequence and flags host disk rollbacks. Live
  `POST /api/admin/theme` pushes require replay-resistant `X-Elektrine-Timestamp`
  (+/- 300s) and `X-Elektrine-Signature` (`HMAC-SHA256`) headers alongside
  constant-time bearer auth.

## Trust boundary (what SEV-SNP UKIs prove and what they do not)

- **Protected against:** A compromised or coerced hosting provider / hypervisor
  inspecting encrypted guest RAM, modifying the kernel or userspace binaries on
  disk, booting a debug/migratable VM, or unsealing disk vaults under a
  different launch measurement.
- **Not eliminated by UKI measurement alone:**
  - Running daemons still receive dynamic runtime config/state from Elektrine's
    central origin (edge site routing, WireGuard peer lists, DKIM sync)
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

- **`mx`**: Mail relay, threshold oracle, and KT witness host (`mta-inbound`,
  `mta-outbound` with built-in pure-Rust `mta-filter`, `monarch`, `kt-witness`, `maid-node`, `uki-seal`).
  Populates KT witness allow and SMTP rate-exempt `nftables` sets dynamically
  from sealed `wg-mesh` peer endpoints plus optional `KT_WITNESS_ALLOW_CIDRS` /
  `SMTP_RATE_EXEMPT_CIDRS`.
- **`edge`**: Confidential Edge & RFC 9458 OHTTP gateway (`elektrine-edge`,
  Caddy with TLS 1.3 RFC 9460 ECH via `{$EDGE_ECH_PUBLIC_NAME:ech.elektrine.com}`
  and RAM-only ACME, `monarch`, `kt-witness`, `elektrine-dns-mirror`, `uki-seal`).
- **`maid`**: Minimal stateless WireGuard exit-node image (`elektrine-maid.efi`;
  bundles `maid-node`, `uki-seal`, and a dedicated WireGuard-only `nftables` guard
  blocking TCP 22 and 25).
- **`node`**: Unified multi-role AMD SEV-SNP Elektrine Compute image
  (`elektrine-node.efi`) activating only roles verified against the hardware-bound
  `role_mask_digest` (`elektrine-node-roles-v1:<sorted_roles>:rspamd=<bool>`),
  including `arblarg_node`, `social_pds`, and `ap_relay` via `elektrine-node-apps`
  (with `ELKRAW01` `node-apps-state` sealing when `sealed_nvme` is enabled) and
  WireGuard-only `mail_bridge` via `elektrined`.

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
built OVMF firmware (`ovmf_sha256` recorded in `.manifest.json`,
`vendor-context/apps/elektrine/priv/security/servury_measured_releases.json`, and
`vendor-context/apps/elektrine/priv/security/vpsbg_measured_releases.json`)
using the `sev_snp_measure_cmd` in `.manifest.json`, and compare against:

- **Reproducible OVMF firmware builds (both providers):**
  - **Servury Blackbox (`edge` / `node`):** [`servury.com/docs/guides/measured-boot/#rebuild`](https://servury.com/docs/guides/measured-boot/#rebuild) (source tree `https://servury.com/downloads/blackbox/2026.12.1/blackbox-images-2026.12.1.tar.gz`, upstream `tianocore/edk2` tag `edk2-stable202505`)
  - **VPS.BG (`mx` / `sof-bg-01` / `witness-bg`):** [`github.com/vpsbg/ovmf-measured-boot`](https://github.com/vpsbg/ovmf-measured-boot)
- **Signed UKI pin feed:** `https://elektrine.com/api/attestations/uki-pins`
  (`.asc` OpenPGP and `.mldsa65.sig` ML-DSA-65 detached signatures)
- **Live attestations & permanent event log:** `https://elektrine.com/transparency`
  (or no-JS `https://elektrine.com/lite/transparency`)

### Optional environment variables

- `UKI_DEBIAN_SNAPSHOT`: Pin Debian 13 (`trixie`) rootfs packages to a
  `snapshot.debian.org` timestamp (strict fail-closed by default via
  `UKI_DEBIAN_SNAPSHOT_STRICT=1`).
- `UKI_BUILDER_DEBIAN_SNAPSHOT`: Pin Debian 12 (`bookworm`) Docker builder
  packages (`systemd-boot-efi`, `busybox-static`, `squashfs-tools`,
  `build-essential`) to a `snapshot.debian.org` timestamp (strict fail-closed
  by default via `UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT=1`).
- `UKI_BOOTSTRAP_PUBKEY`: Bake an Ed25519 public key into the UKI to enforce
  signed hardware-attested RAM bootstrap envelopes.
- `UKI_FORBID_EXT4_DATA`: Defaults to `1` for all UKI profiles (`mx`, `edge`,
  `maid`, `node`; unconditionally `1` for `node`), stripping and blacklisting
  `ext4`/`isofs` and all other untrusted host block/network filesystems (while
  explicitly keeping in-memory `configfs.ko` required by `tsm.ko`/`sev-guest.ko`
  on Linux 6.12+) so every guest boots purely from `ELKRAW01` raw block vaults
  or RAM bootstrap.
- `UKI_REQUIRE_SMT_DISABLED`: Set to `1` (or pass `elektrine.require_smt_disabled=1`
  on the measured kernel cmdline) to fail closed inside the UKI whenever
  `POLICY.SMT != 0` or `PLATFORM_INFO.SMT_EN != 0`. Server, browser, and
  `elektrined` verifiers also support per-pin `"require_smt_disabled": true`
  entries in `uki_measurements.json` alongside global `SEV_SNP_REQUIRE_SMT_DISABLED=true`.
- `UKI_EDGE_PLATFORM_CERT_MODE`: Defaults to `acme_ram` for `edge` UKIs,
  minting the `elektrine.com` / `*.elektrine.com` TLS private key exclusively
  inside SEV-SNP encrypted RAM via DNS-01 (`dns elektrine`) and sealing Caddy's
  cache into the hardware-bound `ELKRAW01` `caddy-cache` slot instead of pulling
  shared private keys from `elektrine.com` (which can also be permanently
  disabled server-side via `EDGE_SERVE_SHARED_PLATFORM_CERT=false`).
- **Multi-party UKI pin co-signing (`scripts/release/cosign_uki_pins.sh`)**:
  Supports M-of-N Ed25519 threshold co-signatures in
  `uki_measurements.json.cosigs.json` (served at
  `/api/attestations/uki-pins.cosigs.json`, verified in `SevSnp` and browser
  WebCrypto via `SEV_SNP_UKI_COSIGN_PUBKEYS`, `SEV_SNP_UKI_COSIGN_THRESHOLD`,
  and `SEV_SNP_UKI_REQUIRE_MULTIPARTY=true`) on top of primary OpenPGP +
  ML-DSA-65 release signatures.
- **External `ELKRAW01` anti-rollback high-water tracking**: `uki-seal` writes
  per-domain sequence counters (`/run/elektrine/{secrets,kt-witness-state,caddy-cache,node-apps-state}.seq`)
  that `elektrine-edge` binds inside its Ed25519-signed `edge-ram-attest-v1`
  `vault_seqs` measurement; `EdgeSites.record_heartbeat/2` enforces monotonic
  progression per UKI launch measurement (`:vault_seq_rollback` on regression or
  stripping).
- **Runtime hardening invariants**:
  - Systemd `EnvironmentFile=` allowlists strip hardcoded unit security invariants
    (`EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX`, `EDGE_PLATFORM_CERT_DIR`,
    `ELEKTRINE_HTTP_REQUIRE_HMAC`, `ELEKTRINE_ORACLE_ONLY`, `MONARCH_*`,
    `KT_WITNESS_LISTEN`, `MANAGE_INTERFACE`, `ELEKTRINE_KT_VERIFY_PUBKEY_HEX`),
    reject `/0` CIDRs, restrict `ELEKTRINE_HTTP_API_LISTEN` and `MONARCH_LISTEN`
    to loopback/CGNAT, and provision `caddy.service` with a minimal
    `/run/elektrine/caddy-acme.env` excluding HMAC/MASQUE secrets.
  - DHCP/RA units enforce `UseRoutes=no`, `UseGateway=yes`, `UseHostname=no`,
    `UseNTP=no`, `UseDomains=no`, and `UseRoutePrefix=no`; nftables enforces
    `cgnat_leak_guard` dropping `100.64.0.0/10` egress off `wg-mesh`/`wg0`;
    `systemd-resolved` enforces `DNSOverTLS=yes` + `DNSSEC=yes`; and
    `elektrine-nts-watchdog.timer` periodically checks `chronyc tracking`.
  - Every UKI daemon isolates peer secrets and shell interpreters with
    `InaccessiblePaths=` and `DevicePolicy=closed`, `elektrine-seal-kt-witness-state`
    uses TOCTOU-free `cp -P` regular-file checks before sealing, and
    `elektrine-uki-mount-data` enforces measured cmdline `ELKRAW01` anti-rollback
    floors (`elektrine.node_apps_min_seq=`, `elektrine.secrets_min_seq=`,
    `elektrine.kt_witness_min_seq=`) fail-closed (including for dedicated `node`
    UKIs with `sealed_nvme`).
  - **ELKRAW01 sequence-bound AEAD (`VAULT_FLAG_SEQ_BOUND`) & anti-rollback:**
    `uki-seal raw-seal` / `raw-unseal` cryptographically bind the raw slot
    `seq` into AEAD AAD (`ELKSEQ01`) and authenticated `VaultPayload.raw_seq`
    so a hypervisor cannot rewrite an older slot's unauthenticated outer header
    sequence to defeat `--min-seq` rollback floors. `elektrine-uki-mount-data`
    fails closed on rollback (without falling through to `:8449` bootstrap or
    skipping min-seq on missing raw disks), enforces IPv4 `/8` and IPv6 `/16`
    CIDR prefix floors, and `elektrine-seal-node-apps-state` uses symlink-safe
    `cp -P` regular-file staging.
  - **Runtime daemon & verifier hardening:** `elektrine-edge` locks platform
    domains (`*.elektrine.{com,net,org}`) to platform HTTPS origin and blocks
    redirect/header-rewrite rules against them, restricts OHTTP relays to
    public HTTPS `/ohttp/relay` endpoints, and resolves/validates DNS before
    dialing TCP forwards. `maid-node` ignores central-server `node_mode` entry
    downgrades, appends trunk `FORWARD` rules below private-CIDR drops, cleans
    stale `wgt*` interfaces, and validates trunk endpoints and peer IP ranges.
    `monarch` locks ephemeral Ristretto255 keys against HTTP rotation/unseal,
    `mta-outbound` rejects replayed sealed envelopes (`409`), `kt-witness`
    signs peer floor responses (`KT_WITNESS_PEER_PUBKEYS`), and all verifiers
    (`admin_transparency_verifier.js`, `elektrined verify`, Nerve,
    `verify_attestation.mjs`, `verify_attestations.py`) enforce profile-scoped
    UKI pinning, Turin `OID_AMD_FMC_SPL`, strict `REPORT_DATA` versioning, and
    full Rekor DSSE + RFC 6962 inclusion verification.
  - `scripts/deploy/roll_uki.py` independently verifies both `:8449` bootstrap
    and pre-unseal live AMD SEV-SNP reports (including `REPORT_DATA` binding)
    locally against AMD KDS, supports `--direct-monarch` over operator WireGuard
    mesh, `./reproduce.sh --ovmf` supports independent OVMF verification, and
    release publishers refuse to overwrite existing immutable UKI tags without
    explicit `--allow-overwrite`.
- `UKI_MIGRATE_EXT4_TO_RAW`: Defaults to `0`; only used with
  `UKI_FORBID_EXT4_DATA=0` for one-time migration of a legacy `ext4` disk to
  `ELKRAW01` raw block storage.
- `ELEKTRINE_MTA_REF` / `ELEKTRINE_MAID_REF` / `ELEKTRINE_SUITE_REF`: Override
  Git refs for the sibling public repositories during `./reproduce.sh`.
