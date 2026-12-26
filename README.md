# elektrine-uki

Reproducible build definitions and verifier (`./reproduce.sh`) for Elektrine's
Measured Boot Unified Kernel Images (`elektrine-<profile>.efi`) on AMD SEV-SNP
VMs.

Each `.efi` image bundles the kernel, initramfs, and a read-only Debian 13
(`trixie`) SquashFS root filesystem. There is no persistent writable root disk;
runtime state lives in RAM overlays (`noexec,nosuid,nodev`) and encrypted raw
disk slots sealed to the hardware measurement.

## Public source repos

All UKIs are built from four public repos:

- [`elektrine-hq/elektrine-uki`](https://github.com/elektrine-hq/elektrine-uki): build scripts, templates (`vendor-context/`), and provider OVMF hashes (`servury_measured_releases.json`, `vpsbg_measured_releases.json`)
- [`elektrine-hq/elektrine-mta`](https://github.com/elektrine-hq/elektrine-mta): `mta-inbound`, `mta-outbound`, `mta-filter`, `monarch`, `elektrine-edge`, `elektrine-dns-mirror`, `elektrine-node-apps`, `uki-seal`
- [`elektrine-hq/maid-node`](https://github.com/elektrine-hq/maid-node): WireGuard exit daemon (`maid-node`)
- [`elektrine-hq/elektrine-suite`](https://github.com/elektrine-hq/elektrine-suite): C2SP Key Transparency witness (`kt-witness`) and `elektrined`

## Profiles

Every profile uses NIC-agnostic `nftables` rules and no hardcoded server IPs or
hostnames. Runtime config comes from the sealed raw block vault or RAM
bootstrap.

- **`mx`**: Primary mail relay (`mta-inbound`, `mta-outbound` with built-in
  `mta-filter`), `monarch`, `kt-witness`, `maid-node`, and `uki-seal`.
- **`edge`**: Edge proxy and OHTTP relay (`elektrine-edge` with TCP/SNI routing
  for `blind_l4` passthrough and `confidential_l7`, Monarch 2-of-N Threshold TLS
  for platform and customer L7 domains, UDP 443 HTTP/3 QUIC forwarding for
  non-Threshold-TLS hosts, Authenticated Origin Pulls, origin TLS SPKI pinning,
  backup origin failover, `cache_epoch` purge, `stale-if-error`, and custom
  error pages; Caddy with TLS 1.3 ECH, HTTP/3, Zstd/Gzip compression, and
  RAM-only DNS-01 ACME; `monarch`, `kt-witness`, `elektrine-dns-mirror`,
  `uki-seal`). `ohttp_relay` targets verified Elektrine clients and pinned
  customer APIs or native apps, not unverified stock browser HTML.
- **`maid`**: Stateless WireGuard exit image (`maid-node`, `uki-seal`,
  WireGuard-only `nftables` rules blocking TCP 22 and 25).
- **`node`**: Multi-role Compute image (`elektrine-node.efi`). Only enables
  roles matching the hardware-bound `role_mask_digest`
  (`arblarg_node`, `social_pds`, `ap_relay`, `mail_bridge`, `maid_exit`,
  `mta_relay`, `edge_proxy`, `kt_witness`, `ohttp_relay`, `monarch_oracle`,
  `dns_secondary`, `maid_entry`). Builds also publish an Ed25519-signed
  `latest/node-releases.json` catalog (verified fail-closed by Compute against
  `deploy/host/elektrine-artifact-signing.pub`) so new releases auto-pin for
  Dedicated Compute and customers can pick releases or opt into auto-updates.

## How it works

- **Read-only boot**: Kernel boots with `lockdown=confidentiality`,
  `module.sig_enforce=1`, `init_on_alloc=1`, `slab_nomerge`, `oops=panic`,
  `random.trust_bootloader=off`, `random.trust_cpu=on`, `efi=noruntime`,
  `systemd.debug_shell=0`, `systemd.import_credentials=no`, and
  `systemd.gpt_auto=0`. `kexec`, SysRq, `systemd-firstboot`, `swap.target`, and
  untrusted systemd generators are disabled or removed.
- **No SSH or interpreters**: `openssh-server`, `sudo`, `cloud-init`,
  `netplan.io`, `python3`, `curl`, `jq`, and pull-updaters are left out of all
  four images. TCP 22 is dropped in `nftables`. Network-facing services also
  mask `/bin/sh`, `/bin/dash`, `/bin/bash`, `perl`, and `awk` via
  `InaccessiblePaths=`.
- **Authenticated time (NTS)**: `chrony` runs client-only over TLS-authenticated
  NTS (`minsources 2`, RAM-only `/run/chrony`). Core daemons wait on
  `elektrine-nts-sync.service` before starting, and `uki-seal` enforces a
  minimum date floor on bootstrap envelopes so a host cannot skew guest time.
- **SEV-SNP raw block vault (`ELKRAW01`)**: At boot, `elektrine-uki-mount-data`
  derives a sealing key from `/dev/sev-guest` (`VCEK` bound to
  `GUEST_POLICY | MEASUREMENT | TCB_VERSION`), checking `DEBUG == 0`,
  `MIGRATE_MA == 0`, `VMPL == 0`, and minimum TCB floors. Secrets and state
  (`secrets`, `kt-witness-state`, `caddy-cache`, `node-apps-state`, `mta-state`)
  are stored in A/B double-buffered raw block slots authenticated with AEAD and
  monotonic sequence numbers (`VAULT_FLAG_SEQ_BOUND`), so the guest kernel never
  mounts a host `ext4` or `isofs` filesystem.
  Host-channel and disk filesystem kernel modules (`ext4`, `isofs`, `fuse`,
  `qemu_fw_cfg`, `virtiofs`, `9p`, etc.) are stripped and blacklisted.
- **`/dev/sev-guest` isolation**: Daemons that do not attest run with
  `PrivateDevices=true` and `DevicePolicy=closed`. Daemons that do attest
  (including `mta-inbound`, `mta-outbound`, `maid-node`, `kt-witness`,
  `elektrine-edge`, and headless `elektrined` for sealed `mail_bridge` leases)
  install an irreversible seccomp filter blocking `SNP_GET_DERIVED_KEY` before
  starting their main loop, so they can request attestation reports without
  accessing sealing keys.
- **Attested RAM bootstrap (`elektrine-uki-bootstrap-v1`)**: On a fresh install
  or UKI upgrade, the guest generates a boot-ephemeral X25519 keypair and nonce
  in locked RAM, serves an AMD SEV-SNP report binding them on TCP 8449 behind a
  temporary drop-all firewall, verifies the operator's Ed25519-signed
  ChaCha20-Poly1305 payload against the baked bootstrap key, and seals secrets
  directly from RAM.
- **Anti-rollback**: `uki-seal` tracks monotonic vault sequence numbers
  (`/run/elektrine/*.seq`) and reports them in signed attestations so Elektrine
  rejects host disk rollbacks. `kt-witness` also checks WireGuard-mesh peer
  witnesses (`KT_WITNESS_PEER_FLOOR_URLS`, `KT_WITNESS_PEER_PUBKEYS`) to catch
  snapshot rollbacks.
- **Signed edge config, Threshold TLS & RAM-only TLS**: `elektrine-edge`
  requires Ed25519 signatures and expiry checks on config bundles against the
  pinned key. For platform and customer L7 domains (`customer_threshold_tls_certs`
  in `ConfigBundle`, carrying `host`, `fullchain_pem`, `tweak_domain`,
  `tweak_epoch`, optional `spki_sha256`, and optional `key_id`), Monarch 2-of-N
  Threshold TLS derives per-domain tweaked P-256 keys (`Q_domain = Q_group + t * G`
  using `"elektrine-customer-tls-tweak-v1\0" || norm_domain || "\0" || epoch_u64_be`
  mod `P256_N`) over one shared pre-signature pool so edge RAM never holds
  long-term TLS private keys. `elektrine-edge` cryptographically verifies every
  customer cert's leaf X.509 SPKI against `Q_domain` before installing, disables
  TLS 1.3 resumption tickets (`send_tls13_tickets = 0`, `NoServerSessionStorage`),
  and sends `Alt-Svc: clear` to prevent browsers from upgrading Threshold-TLS
  hosts to Caddy UDP :443. If a host reboots (for example to attach a physical
  `TEE.fail` DDR5 interposer), Monarch Boot-Gate returns `403` and blocks
  signing for both platform and customer Threshold-TLS domains. Non-Threshold-TLS
  Caddy certs on `edge` UKIs are issued inside SEV-SNP RAM via DNS-01 (Let's
  Encrypt primary with ZeroSSL fallback) and seal `caddy-cache` strictly to
  `GUEST_FIELD_MEASUREMENT` by default (or chip+policy+TCB `VCEK` mixed with a
  dedicated offline `EDGE_CADDY_CACHE_WRAP_KEY`, never control-plane-shared
  bearer tokens) so ACME private keys stay hardware-isolated. Dedicated `node`
  UKIs apply the same upgrade-surviving wrap binding to `node-apps-state` via a
  per-node `NODE_APPS_STATE_WRAP_KEY` (with 16 MiB A/B raw vault slots on NVMe
  disks >= 161 MiB, keeping 4 MiB compatibility for legacy/small disks), while
  `secrets`, `kt-witness-state`, and `mta-state` remain strictly
  measurement-bound. Theme config is passed via `NODE_THEME_B64` (URL-safe
  base64) alongside the legacy `NODE_THEME_JSON` fallback.

## Trust boundary

- **Covered**: A hosting provider or hypervisor trying to read guest RAM, swap
  out the kernel or userspace binaries, boot a debug/migratable VM, or unseal
  disk vaults under a different image.
- **Not covered by the image hash alone**:
  - Live daemons still pull runtime config from Elektrine (edge routing,
    WireGuard peers, DKIM keys) and receive Monarch unseal shares. Edge config
    revisions and UKI measurement pins are logged in Key Transparency and
    published on [`/transparency`](https://elektrine.com/transparency). While a
    `confidential_l7` edge is healthy and unquarantined, L7 termination uses
    ephemeral TLS session keys in SEV-SNP RAM for WAF and caching; customer
    sites with high-sensitivity routes (`checkout.`, `api.`, `admin.`,
    `webhooks.`) should use the `confidential_l7` + `blind_l4` Zero-Trust Split
    so those routes terminate TLS end-to-end on the origin with zero edge keys.
  - `UKI_REQUIRE_SMT_DISABLED=1` (opt-in for single-tenant bare-metal hosts
    with host SMT disabled in BIOS) bakes `nosmt` into the measured kernel
    cmdline and refuses to unseal when host `POLICY.SMT=1` or `platform_info.SMT=1`.
    Defaults to `0` for cloud SEV-SNP hosts (VPS.BG, Servury, Onidel) that run
    host SMT enabled. Monarch Boot-Gate (`UKI_BOOT_GATE_REQUIRED=1` or
    configuring `MONARCH_BOOT_GATE_URLS`) and raw-vault sequence floors
    (`UKI_REQUIRE_MIN_SEQ=1` / `elektrine.*_min_seq=<N>`) fail closed when
    enabled.
  - `.forgejo/workflows/uki.yml` produces detached Ed25519 `.efi.sha256.sig`
    and `.manifest.json.sig` release signatures verified by
    `scripts/deploy/roll_uki.py --require-signed-release`.

## Reproducing and verifying a release

Needs Linux with Docker (`docker buildx`), `git`, `python3`, and
`sev-snp-measure` (when verifying launch digests against `--ovmf`):

```sh
git clone https://github.com/elektrine-hq/elektrine-uki.git
cd elektrine-uki

# Download elektrine-<profile>.manifest.json from GitHub Releases and the
# provider OVMF firmware image, then run:
./reproduce.sh --manifest /path/to/elektrine-mx.manifest.json --ovmf /path/to/OVMF.fd
```

`./reproduce.sh` clones the sibling repos, pins both the Debian 13 rootfs and
Debian 12 builder toolchains to the exact `snapshot.debian.org` timestamps in the
manifest, builds `elektrine-<profile>.efi`, checks its SHA-256 against the
manifest, and computes the AMD SEV-SNP launch digest locally from `--ovmf` with
`sev-snp-measure`. When `--manifest` is passed without `--ovmf`, `./reproduce.sh`
fails closed rather than silently trusting Elektrine's `vendor-context/`
pre-hashes; pass `--allow-vendor-prehash` to explicitly opt into SHA-256-only
reproduction.

If the manifest includes `bootstrap_pubkey_sha256`, pass the published Ed25519
bootstrap public key:

```sh
UKI_BOOTSTRAP_PUBKEY=263252ff52c0e351bf0c0750ee0a4aeb859e2b52190baca128fbb73fed244199 \
  ./reproduce.sh --manifest /path/to/elektrine-mx.manifest.json
```

To verify the AMD SEV-SNP launch digest, run the `sev_snp_measure_cmd` from the
manifest against the provider's OVMF image (`ovmf_sha256` in the manifest):

- **Servury Blackbox (`edge`, `node`)**: [`servury.com/docs/guides/measured-boot/#rebuild`](https://servury.com/docs/guides/measured-boot/#rebuild)
- **VPS.BG (`mx`, `sof-bg-01`, `witness-bg`)**: [`github.com/vpsbg/ovmf-measured-boot`](https://github.com/vpsbg/ovmf-measured-boot)
- **Signed UKI pins**: `https://elektrine.com/api/attestations/uki-pins` (`.asc` OpenPGP, `.mldsa65.sig` ML-DSA-65, and optional M-of-N `.cosigs.json`)
- **Live attestations**: `https://elektrine.com/transparency` (no-JS: `https://elektrine.com/lite/transparency`)

## Build environment variables

- `UKI_DEBIAN_SNAPSHOT` / `UKI_BUILDER_DEBIAN_SNAPSHOT`: `snapshot.debian.org`
  timestamps for the guest rootfs and Docker builder (strict fail-closed by
  default).
- `UKI_BOOTSTRAP_PUBKEY`: Ed25519 public key baked into the image for attested
  RAM bootstrap envelopes.
- `UKI_REQUIRE_SMT_DISABLED`: Defaults to `0` for cloud SEV-SNP hosts where
  host SMT is enabled (`POLICY.SMT=1`). Set to `1` (or pass
  `elektrine.require_smt_disabled=1` on the cmdline) on bare-metal hosts with
  SMT disabled in BIOS to bake `nosmt` and refuse unseal if SMT is enabled.
- `UKI_BOOT_GATE_REQUIRED`: Set to `1` (or pass `elektrine.boot_gate_required=1`
  on the cmdline, or populate `MONARCH_BOOT_GATE_URLS`) to require Monarch
  Boot-Gate quorum approval and a non-zero vault sequence floor before unseal.
- `UKI_REQUIRE_MIN_SEQ`: Set to `1` (or pass `elektrine.require_min_seq=1` on
  the cmdline) to enforce a minimum raw vault sequence floor (`>= 1`) by default.
- `ELEKTRINE_MTA_REF` / `ELEKTRINE_MAID_REF` / `ELEKTRINE_SUITE_REF`: Override
  Git refs for the sibling repos in `./reproduce.sh`.
