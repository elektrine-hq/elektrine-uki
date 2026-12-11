# elektrine-uki

Build definitions for Elektrine's immutable, RAM-only Measured Boot Unified
Kernel Images (`elektrine-<profile>.efi`) targeting AMD SEV-SNP hosts. Each image
boots a compressed read-only Debian 13 (`trixie`) `squashfs` directly from UKI
with no persistent writable root filesystem.

## Security model

- **Read-only kernel & rootfs:** Boots with `lockdown=confidentiality`,
  `module.sig_enforce=1`, `kexec` and SysRq disabled, a read-only `squashfs`
  root, and `noexec,nosuid,nodev` RAM overlays for runtime state.
- **No remote shell, interpreter, or update channel:** `openssh-server`, `sudo`,
  `cloud-init`, `netplan.io`, `python3`, `python3-yaml`, `curl`, `jq`, and
  agent pull-updaters are omitted from all four UKI profiles (`mx`, `edge`,
  `maid-node`, `node`); TCP port `22` is closed in `nftables`. All boot-time
  network/WireGuard importers, ECH export, ACME DNS-01 hooks, attested RAM
  bootstrap, and dedicated-node helpers are compiled into `/usr/local/bin/uki-seal`.
  Updating code or config requires booting a newly measured image.
- **SEV-SNP hardware-sealed secrets & attested RAM bootstrap:** At boot,
  `elektrine-uki-mount-data` unseals disk secrets via `/dev/sev-guest`
  (`uki-seal`), enforcing `POLICY.DEBUG == 0`, `POLICY.MIGRATE_MA == 0`,
  `VMPL == 0`, and a minimum `REPORTED_TCB` floor (CVE-2024-56161) before
  deriving the `VCEK` key bound to the guest measurement. When booting a new UKI
  measurement with a baked Ed25519 bootstrap pubkey, the guest enters
  hardware-attested RAM bootstrap (`elektrine-uki-bootstrap-v1` on TCP `8449`
  behind a temporary drop-all `nftables` guard): it generates a boot-ephemeral
  X25519 keypair + challenge nonce in mlocked RAM, serves an AMD SEV-SNP report
  binding `SHA-512("elektrine-uki-bootstrap-v1:" || node_id || ":" || nonce || ":" || x25519_pub)`,
  verifies the operator's Ed25519-signed ChaCha20-Poly1305 envelope, and
  hardware-seals directly to `elektrine-sealed-secrets.bin` without ever staging
  plaintext secrets on disk or booting an unmeasured staging OS. Unsealed
  plaintext secrets on an SEV-SNP host fail closed unless an explicit legacy
  one-time signed bootstrap is triggered.
- **Reproducible manifests & offline measurement verification:** Builds pin
  Debian packages via `UKI_DEBIAN_SNAPSHOT` and fail closed by default
  (`UKI_DEBIAN_SNAPSHOT_STRICT=1`), emitting `elektrine-<profile>.manifest.json`
  with kernel cmdline, package list, binary SHA-256 digests,
  `UKI_DEBIAN_SNAPSHOT`, `ovmf_sha256`, precomputed
  `servury_expected_measurements`, and the `sev-snp-measure` command.

## Profiles

- **`mx`** - Mail relay & threshold oracle host (`mta-inbound`, `mta-outbound`,
  `rspamd`, `monarch`, `kt-witness`, and `maid-node`) communicating over static
  `systemd-networkd` WireGuard.
- **`maid-node`** - Minimal stateless WireGuard exit-node image (`maid-node`,
  `uki-seal`, `nftables`).
- **`edge`** - Confidential Edge & RFC 9458 OHTTP gateway image (`elektrine-edge`,
  Caddy with TLS 1.3 RFC 9460 ECH and RAM-only on-demand TLS, optional `monarch`
  RAM-only VOPRF oracle, optional `kt-witness` C2SP Key Transparency witness with
  AMD SEV-SNP `GET /attestation`, `uki-seal`, and `nftables`).
- **`node`** - Unified multi-role AMD SEV-SNP Elektrine Compute image
  (`elektrine-node.efi`) bundling `maid-node`, `elektrine-edge`, `caddy`,
  `mta-inbound`, `mta-outbound`, `rspamd`, `kt-witness`, `monarch`,
  `elektrine-dns-mirror`, `uki-seal`, and `elektrine-node-bootstrap`. All role
  daemons stay disabled by default until `elektrine-node-bootstrap.service`
  validates `/run/elektrine/node.env` (bootstrapped over hardware-attested
  X25519+AES-256-GCM or unsealed via `uki-seal`), verifies the canonical SHA-256
  `role_mask_digest`
  (`elektrine-node-roles-v1:<sorted_roles>:rspamd=<bool>`), applies strict
  role-scoped `nftables` (TCP `22` unconditionally blocked; inbound/outbound TCP
  `25` blocked unless `mta_relay` is enabled; `maid_entry` strictly locked to
  forward `wg*` only into `wgt*` exit trunks with zero open-web egress), starts
  only selected role units (`maid_exit`, `maid_entry`, `mta_relay`,
  `edge_proxy`, `kt_witness`, `ohttp_relay`, `monarch_oracle`,
  `dns_secondary`), automatically rotates ephemeral `:8443`/SMTP TLS certs
  before expiry, and posts signed boot attestation
  (`POST /api/compute/:public_id/attest` with `role_mask_digest` bound into AMD
  SEV-SNP `REPORT_DATA`) and periodic heartbeats
  (`POST /api/compute/:public_id/heartbeat`).

## Building

Requires Linux with Docker (runs `mmdebstrap` and `mksquashfs` inside a build
container and writes artifacts to `deploy/uki/out/`):

```sh
./build.sh --profile mx
./build.sh --profile node
```

Optional environment variables:

- `UKI_DEBIAN_SNAPSHOT` - Pin Debian packages to a `snapshot.debian.org` timestamp.
- `UKI_DEBIAN_SNAPSHOT_STRICT` - Defaults to `1` (fail closed if the pinned
  snapshot is unreachable; set `0` only to explicitly opt out).
- `UKI_BOOTSTRAP_PUBKEY` - Bake an Ed25519 public key into the UKI to enable
  hardware-attested RAM bootstrap and require signed bootstrap envelopes.

## Verifying a release

Compare the `elektrine-<profile>.efi` SHA-256 and reproduce the AMD SEV-SNP
launch digest using the `sev_snp_measure_cmd` command in `.manifest.json`
against your hypervisor's OVMF firmware, then cross-check against Elektrine's
signed pin feed (for `mx`/`edge` fleet UKIs) or per-VM `SevSnpMeasure` against
`apps/elektrine/priv/security/servury_measured_releases.json` (for Dedicated
Compute `node` UKIs):

- Pin list & signatures: `https://elektrine.com/api/attestations/uki-pins`
  (`.asc` and `.mldsa65.sig`)
- Live attestation status: `https://elektrine.com/transparency`

## Rolling fleet UKIs

Once `.forgejo/workflows/uki.yml` publishes a new GitHub Release
(`uki-mx-*` / `uki-edge-*`), roll the AMD SEV-SNP fleet sequentially from an
operator workstation holding `pass` and `~/.elektrine-keys`:

```sh
# Check live UKI tags against latest GitHub Releases (no mutations):
scripts/deploy/roll_uki.sh --status

# Roll mx.elektrine.com, nl-edge-01, and ca-edge-01 sequentially, unseal
# Monarch 3/3 in RAM, sync DKIM keys, and hybrid-sign uki_measurements.json:
scripts/deploy/roll_uki.sh --all

# Roll specific host(s) or also GPG-commit, push main, wait for deploy, and
# verify live attestations + status.elektrine.com:
scripts/deploy/roll_uki.sh --host mx --push
scripts/deploy/roll_uki.sh --host edges --push
```

Because `uki-seal` binds disk secrets to `GUEST_POLICY | MEASUREMENT | TCB_VERSION`,
`roll_uki.sh` boots hosts directly into the new Measured Boot UKI and uses
hardware-attested RAM bootstrap (`elektrine-uki-bootstrap-v1`) by default: it
verifies the guest's AMD SEV-SNP report (`ARK -> ASK -> VCEK`), `REPORT_DATA`,
and offline `SevSnpMeasure` launch digest before encrypting `pass` secrets in
RAM to the guest's ephemeral X25519 key (HKDF-SHA256 + ChaCha20-Poly1305) with
an Ed25519 signature (pass `--legacy-staging` only if falling back to an
unmeasured Debian 13 staging SSH boot for bare-disk migration). Before unsealing
Monarch or moving to the next edge node, `roll_uki.sh` verifies live IPv4 +
IPv6 HTTPS `/health` (and absence of unreachable `alt-svc: h3=":18443"`), a
fresh post-boot edge heartbeat + ECH config, and pre-unseal SEV-SNP measurement
parity, preserves Monarch 2-of-3 quorum, prunes superseded pins for the rolled
profile(s), and hybrid-signs only
`apps/elektrine/priv/security/uki_measurements.json` via
`scripts/release/sign_canary.sh --uki-only`.
