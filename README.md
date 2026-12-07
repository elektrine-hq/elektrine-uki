# elektrine-uki

Build definitions for Elektrine's immutable, RAM-only Measured Boot Unified
Kernel Images (`elektrine-<profile>.efi`) targeting AMD SEV-SNP hosts. Each image
boots a compressed read-only Debian 13 (`trixie`) `squashfs` directly from UKI
with no persistent writable root filesystem.

## Security model

- **Read-only kernel & rootfs:** Boots with `lockdown=confidentiality`,
  `module.sig_enforce=1`, `kexec` and SysRq disabled, a read-only `squashfs`
  root, and `noexec,nosuid,nodev` RAM overlays for runtime state.
- **No remote shell or update channel:** `openssh-server`, `sudo`, `cloud-init`,
  and agent pull-updaters are omitted from the image; TCP port `22` is closed in
  `nftables`. Updating code or config requires booting a newly measured image.
- **SEV-SNP hardware-sealed secrets:** At boot, `elektrine-uki-mount-data`
  unseals disk secrets via `/dev/sev-guest` (`uki-seal`), enforcing
  `POLICY.DEBUG == 0`, `POLICY.MIGRATE_MA == 0`, `VMPL == 0`, and a minimum
  `REPORTED_TCB` floor (CVE-2024-56161) before deriving the `VCEK` key bound to
  the guest measurement. Unsealed plaintext secrets on an SEV-SNP host fail
  closed unless an explicit one-time bootstrap (optionally Ed25519-signed) is
  triggered.
- **Reproducible manifests:** Builds emit `elektrine-<profile>.manifest.json`
  with kernel cmdline, package list, binary SHA-256 digests, optional
  `UKI_DEBIAN_SNAPSHOT` / `ovmf_sha256`, and the `sev-snp-measure` command for
  the image.

## Profiles

- **`mx`** — Mail relay & threshold oracle host (`mta-inbound`, `mta-outbound`,
  `rspamd`, `monarch`, `kt-witness`, and `maid-node`) communicating over static
  `systemd-networkd` WireGuard.
- **`maid-node`** — Minimal stateless WireGuard exit-node image (`maid-node`,
  `uki-seal`, `nftables`).
- **`edge`** — Confidential Edge & RFC 9458 OHTTP gateway image (`elektrine-edge`
  fronting TCP/443 with SNI `blind_l4` passthrough + streaming HTTP/WebSocket
  proxy + native Edge Rules engine + opt-in RAM GET cache + native Atomine PoW
  for both `public` and `platform` origins + SSRF guard + connection caps & idle
  timeouts + validated `EDGE_ECH_CONFIG_FILE` hot-reload, static Caddy `v2.10.2`
  with native TLS 1.3 RFC 9460 ECH (`ech ech.elektrine.com` +
  `elektrine-edge-export-ech` exporting `/run/elektrine-edge/ech-config-list.b64`),
  built-in `dns.providers.elektrine` DNS-01 ACME module (multi-edge custom-domain
  on-demand TLS via `/_edge/site/v1/acme/txt` with HTTP-01/ALPN fallback),
  and RAM-only `/run/caddy` `http_port 80` / `https_port 18443` on-demand TLS
  with discarded logs + `elektrine-edge-acme-dns`, automatic RAM-only platform
  wildcard cert sync (`/_edge/site/v1/platform-cert` → `/run/elektrine-edge/certs/`
  + `PathChanged=` Caddy reload so `elektrine.com` & `*.elektrine.com` serve zero-ACME
  wildcard TLS across unlimited reboots/upgrades), periodic SEV-SNP `uki-seal`
  persistence of `/run/caddy` (`/mnt/uki/elektrine-caddy-cache.bin`) for customer
  custom domains, hourly-rotating SEV-SNP RAM source-token hashing
  (`EDGE_SOURCE_TOKEN_EPOCH_SECS`, default 3600s; `X-Elektrine-Edge-Source` /
  `X-Elektrine-Edge-Source-Auth` sent only to Elektrine's own origin while
  stripping raw client IP headers), v3 SEV-SNP `REPORT_DATA` binding of the
  active L7 TLS leaf certificate SPKI SHA-256 (`EDGE_TLS_CERT_FILE` or
  `<EDGE_PLATFORM_CERT_DIR>/fullchain.pem`), optional L4 TCP
  passthrough (`EDGE_TCP_FORWARDS` for IRC `:6697`, XMPP `:5222`/`:5269`,
  IMAP/POP3/SMTP `:993`/`:995`/`:465`/`:587` with `+edge_source` signed `EES1`
  preamble or `+proxy` v2, DoT `:853`, and Git SSH `:2222`, guarded by per-source
  concurrency/rate limits in SEV-SNP RAM), optional `monarch` RAM-only VOPRF
  oracle (`elektrine-monarch.service`, enabled when `/opt/elektrine-monarch/monarch.env`
  is sealed into the vault, bound strictly to the private `wg-mesh` WireGuard
  interface and never exposed on `eth0`), `uki-seal` with `EDGE_ENV_ALLOW_RE`
  URL pinning, `nftables`, and optional `gre-edge0` Layer 1 ingress tunnel).

## Fronting `elektrine.com` behind Confidential Edge (Cutover Checklist)

1. **Control-plane URL:** Never point `EDGE_CONTROL_PLANE_URL` at `https://elektrine.com`
   once `elektrine.com` resolves to the edge box. Use an unproxied origin subdomain
   (`https://origin.elektrine.com`) or WireGuard/CGNAT URL (`http://100.64.x.x:4000`).
2. **Main-server exemptions (before moving DNS):**
   - Set `EDGE_SITE_IPV4` / `EDGE_SITE_IPV6` (comma-separated) in both
     `/etc/elektrine/host.env` (re-apply `nftables`, and re-enable the deploy CI VM
     SSH rule in `/etc/nftables.d/elektrine-ci.nft` if `setup_host.sh --apply` reset it)
     and `.env.production` (automatically exempts the edge IP in Ergo IRC
     `ip-limits.exempted` via `deploy/irc/start.sh`).
   - Keep `ATOMINE_GATE_SITE_ENABLED=false` and `ATOMINE_GATE_AUTO_SITE_ENABLED=false`
     on the main server so PoW runs once at the edge.
   - Keep `EDGE_ORIGIN_LOCKDOWN=false` until DNS cutover is verified.
3. **Edge UKI `/etc/elektrine-edge/env`:**
   - Configure `EDGE_SITE_TOKEN`, `EDGE_SITE_HMAC_SECRET`,
     `EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX`, and `EDGE_TCP_FORWARDS` for IRC/XMPP/IMAP/POP3/SMTP/DoT/Git SSH
     (using `+edge_source` against origin's IPv4 address on `993`, `995`, `465`, `587`
     so kernel iptables DNAT preserves the edge source IP instead of IPv6 `docker-proxy` NAT).
   - Platform wildcard TLS (`elektrine.com` + `*.elektrine.com` including `www`,
     `bsky`, `mta-sts`, `autoconfig`, `autodiscover`, and user profiles) syncs
     automatically into `/run/elektrine-edge/certs/`.
4. **Verify & lock down:**
   - Keep `origin`, `turn` (WebRTC TURN/STUN), `mx`, `mail` (backup MX `:25`),
     `git` (Forgejo CI package uploads), `ns1`/`ns2`, and `status` direct (unproxied).
   - Flip `elektrine.com` (`@`), `*`, `www`, `bsky`, `media`, `upload`, `conference`,
     `xmpp`, and `edge` to proxied and verify web, JMAP/DAV, DoT `:853`, IMAP/POP3/SMTP,
     IRC, and XMPP through the edge nodes.
   - Flip `EDGE_ORIGIN_LOCKDOWN=true` in `/etc/elektrine/host.env` and re-apply `nftables`
     only after all forwarded mail/web traffic is verified and DNS TTL has drained.
   - Flip `STATUS_CHECK_EDGE=true` in `/etc/elektrine-status/env` on `aux-us-01`.
5. **Full origin-IP hiding (optional next step):**
   - Move `ns1.elektrine.com` (UDP/TCP 53) to a second small secondary-DNS VPS (making
     the main server a hidden primary over WireGuard) and move `coturn` (UDP 3478) off-origin,
     then rotate the main server's IP.

## Building

Requires Linux with Docker (runs `mmdebstrap` and `mksquashfs` inside a build
container and writes artifacts to `deploy/uki/out/`):

```sh
./build.sh --profile mx
```

Optional environment variables:

- `UKI_DEBIAN_SNAPSHOT` — Pin Debian packages to a `snapshot.debian.org` timestamp.
- `UKI_BOOTSTRAP_PUBKEY` — Bake an Ed25519 public key into the UKI so one-time
  secret sealing requires a signed bootstrap manifest.

## Deploying to a fresh AMD SEV-SNP host

While the host is still running initial Debian + SSH, run the one-shot installer
([`scripts/deploy/bootstrap_uki_host.sh`](../../scripts/deploy/bootstrap_uki_host.sh))
to verify the `.efi` SHA-256, stage secrets (`0600`) + `/elektrine-uki-seal-bootstrap`,
install the UKI into `/boot/efi/EFI/elektrine/`, and configure `efibootmgr`:

```sh
sudo scripts/deploy/bootstrap_uki_host.sh \
  --profile edge \
  --github-tag uki-edge-<hash> \
  --env-file ./edge.env \
  --wg-conf ./wg-mesh.conf \
  --reboot
```

## Verifying a release

Compare the `elektrine-<profile>.efi` SHA-256 and `sev_snp_measurement` from the
release `.manifest.json` using `sev-snp-measure` against your hypervisor's OVMF
firmware, then cross-check against Elektrine's signed pin feed:

- Pin list & signatures: `https://elektrine.com/api/attestations/uki-pins`
  (`.asc` and `.mldsa65.sig`)
- Live attestation status: `https://elektrine.com/transparency`
