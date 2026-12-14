#!/usr/bin/env bash
# Standalone reproducible builder and verifier for Elektrine Measured Boot UKIs.
#
# Assembles the exact Docker build context from the public GitHub repositories
# (elektrine-uki + vendor-context + elektrine-mta + maid-node + elektrine-suite),
# builds `elektrine-<profile>.efi` with pinned Debian snapshots, and optionally
# compares the resulting SHA-256 and AMD SEV-SNP expected launch digests against
# a published `elektrine-<profile>.manifest.json`.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

PROFILE="mx"
OUT_DIR="${SCRIPT_DIR}/out"
MANIFEST_PATH=""
MTA_REPO="${ELEKTRINE_MTA_REPO:-https://github.com/elektrine-hq/elektrine-mta.git}"
MAID_REPO="${ELEKTRINE_MAID_REPO:-https://github.com/elektrine-hq/maid-node.git}"
SUITE_REPO="${ELEKTRINE_SUITE_REPO:-https://github.com/elektrine-hq/elektrine-suite.git}"
MTA_REF="${ELEKTRINE_MTA_REF:-main}"
MAID_REF="${ELEKTRINE_MAID_REF:-main}"
SUITE_REF="${ELEKTRINE_SUITE_REF:-main}"
OVMF_PATH=""
VCPUS="${UKI_VCPU_COUNT:-1}"
VCPU_TYPE="${UKI_VCPU_TYPE:-EPYC-Milan}"
KEEP_CONTEXT=0

usage() {
  cat <<'EOF'
Usage: ./reproduce.sh [options]

Options:
  --profile <mx|maid|edge|node>  UKI profile to build (default: mx, or read from --manifest)
  --manifest <path>                   Published elektrine-<profile>.manifest.json to reproduce & verify
  --out <dir>                         Output directory (default: ./out)
  --ovmf <path/to/OVMF.fd>            Independent OVMF firmware image for local sev-snp-measure verification
  --vcpus <n>                         vCPU count for --ovmf sev-snp-measure (default: 1)
  --vcpu-type <type>                  vCPU model for --ovmf sev-snp-measure (default: EPYC-Milan)
  --mta-ref <git-ref>                 Branch/tag/commit for elektrine-hq/elektrine-mta (default: main)
  --maid-ref <git-ref>                Branch/tag/commit for elektrine-hq/maid-node (default: main)
  --suite-ref <git-ref>               Branch/tag/commit for elektrine-hq/elektrine-suite (default: main)
  --keep-context                      Preserve temporary build context directory for inspection
  -h, --help                          Show this help text

Environment overrides:
  UKI_DEBIAN_SNAPSHOT                 Pinned snapshot.debian.org timestamp for Debian 13 rootfs
  UKI_BUILDER_DEBIAN_SNAPSHOT         Pinned snapshot.debian.org timestamp for Debian 12 builder tools
  UKI_BOOTSTRAP_PUBKEY                Ed25519 bootstrap public key baked into the UKI (if enabled)
  ELEKTRINE_MTA_REPO / ELEKTRINE_MAID_REPO / ELEKTRINE_SUITE_REPO
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      PROFILE="${2:?missing value for --profile}"
      shift 2
      ;;
    --manifest)
      MANIFEST_PATH="${2:?missing value for --manifest}"
      shift 2
      ;;
    --out)
      OUT_DIR="${2:?missing value for --out}"
      shift 2
      ;;
    --ovmf)
      OVMF_PATH="${2:?missing value for --ovmf}"
      shift 2
      ;;
    --vcpus)
      VCPUS="${2:?missing value for --vcpus}"
      shift 2
      ;;
    --vcpu-type)
      VCPU_TYPE="${2:?missing value for --vcpu-type}"
      shift 2
      ;;
    --mta-ref)
      MTA_REF="${2:?missing value for --mta-ref}"
      shift 2
      ;;
    --maid-ref)
      MAID_REF="${2:?missing value for --maid-ref}"
      shift 2
      ;;
    --suite-ref)
      SUITE_REF="${2:?missing value for --suite-ref}"
      shift 2
      ;;
    --keep-context)
      KEEP_CONTEXT=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

EXPECTED_SHA=""
if [[ -n "$MANIFEST_PATH" ]]; then
  if [[ ! -f "$MANIFEST_PATH" ]]; then
    echo "Error: manifest not found: ${MANIFEST_PATH}" >&2
    exit 1
  fi
  eval "$(
    python3 - "$MANIFEST_PATH" <<'PY'
import json, re, shlex, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    m = json.load(fh)
def emit(k, v, pattern=None):
    if v is not None and str(v) != "":
        s = str(v)
        if pattern and not re.fullmatch(pattern, s):
            raise SystemExit(f"Error: untrusted manifest field {k} failed validation: {s!r}")
        print(f"{k}={shlex.quote(s)}")
snap_re = r"[0-9]{8}T[0-9]{6}Z"
hex64_re = r"[0-9a-fA-F]{64}"
tree_re = r"[A-Za-z0-9._-]{1,64}"
emit("M_PROFILE", m.get("profile"), r"(mx|maid|edge|node)")
emit("M_SHA", m.get("sha256"), hex64_re)
emit("M_DEBIAN_SNAPSHOT", m.get("debian_snapshot"), snap_re)
emit("M_BUILDER_SNAPSHOT", m.get("builder_debian_snapshot"), snap_re)
emit("M_OVMF_SHA256", m.get("ovmf_sha256"), hex64_re)
emit("M_BOOTSTRAP_PUBKEY_SHA256", m.get("bootstrap_pubkey_sha256"), hex64_re)
if isinstance(m.get("forbid_ext4_data"), bool):
    emit("M_FORBID_EXT4_DATA", "1" if m.get("forbid_ext4_data") else "0", r"[01]")
if isinstance(m.get("migrate_ext4_to_raw"), bool):
    emit("M_MIGRATE_EXT4_TO_RAW", "1" if m.get("migrate_ext4_to_raw") else "0", r"[01]")
if isinstance(m.get("require_smt_disabled"), bool):
    emit("M_REQUIRE_SMT_DISABLED", "1" if m.get("require_smt_disabled") else "0", r"[01]")
emit("M_EDGE_PLATFORM_CERT_MODE", m.get("edge_platform_cert_mode"), r"(acme_ram|synced)")
trees = m.get("source_trees") or {}
emit("M_MTA_TREE", trees.get("elektrine_mta"), tree_re)
emit("M_MAID_TREE", trees.get("maid_node"), tree_re)
emit("M_SUITE_TREE", trees.get("elektrine_suite"), tree_re)
emit("M_UKI_TREE", trees.get("elektrine_uki"), tree_re)
emit("M_RSPAMD_TREE", trees.get("rspamd_config"), tree_re)
commits = m.get("source_commits") or {}
commit_re = r"[0-9a-fA-F]{7,40}"
emit("M_MTA_COMMIT", commits.get("elektrine_mta"), commit_re)
emit("M_MAID_COMMIT", commits.get("maid_node"), commit_re)
emit("M_SUITE_COMMIT", commits.get("elektrine_suite"), commit_re)
PY
  )"
  [[ -n "${M_PROFILE:-}" ]] && PROFILE="$M_PROFILE"
  EXPECTED_SHA="${M_SHA:-}"
  if [[ "$MTA_REF" == "main" && -n "${M_MTA_COMMIT:-}" ]]; then
    MTA_REF="$M_MTA_COMMIT"
  fi
  if [[ "$MAID_REF" == "main" && -n "${M_MAID_COMMIT:-}" ]]; then
    MAID_REF="$M_MAID_COMMIT"
  fi
  if [[ "$SUITE_REF" == "main" && -n "${M_SUITE_COMMIT:-}" ]]; then
    SUITE_REF="$M_SUITE_COMMIT"
  fi
  if [[ -z "${UKI_DEBIAN_SNAPSHOT:-}" && -n "${M_DEBIAN_SNAPSHOT:-}" ]]; then
    export UKI_DEBIAN_SNAPSHOT="$M_DEBIAN_SNAPSHOT"
  fi
  if [[ -z "${UKI_BUILDER_DEBIAN_SNAPSHOT:-}" && -n "${M_BUILDER_SNAPSHOT:-}" ]]; then
    export UKI_BUILDER_DEBIAN_SNAPSHOT="$M_BUILDER_SNAPSHOT"
  fi
  if [[ -z "${UKI_OVMF_SHA256:-}" && -n "${M_OVMF_SHA256:-}" ]]; then
    export UKI_OVMF_SHA256="$M_OVMF_SHA256"
  fi
  if [[ -z "${UKI_FORBID_EXT4_DATA:-}" && -n "${M_FORBID_EXT4_DATA:-}" ]]; then
    export UKI_FORBID_EXT4_DATA="$M_FORBID_EXT4_DATA"
  fi
  if [[ -z "${UKI_MIGRATE_EXT4_TO_RAW:-}" && -n "${M_MIGRATE_EXT4_TO_RAW:-}" ]]; then
    export UKI_MIGRATE_EXT4_TO_RAW="$M_MIGRATE_EXT4_TO_RAW"
  fi
  if [[ -z "${UKI_REQUIRE_SMT_DISABLED:-}" && -n "${M_REQUIRE_SMT_DISABLED:-}" ]]; then
    export UKI_REQUIRE_SMT_DISABLED="$M_REQUIRE_SMT_DISABLED"
  fi
  if [[ -z "${UKI_EDGE_PLATFORM_CERT_MODE:-}" && -n "${M_EDGE_PLATFORM_CERT_MODE:-}" ]]; then
    export UKI_EDGE_PLATFORM_CERT_MODE="$M_EDGE_PLATFORM_CERT_MODE"
  fi
  if [[ -z "${UKI_MTA_TREE_SHA:-}" && -n "${M_MTA_TREE:-}" ]]; then
    export UKI_MTA_TREE_SHA="$M_MTA_TREE"
  fi
  if [[ -z "${UKI_MAID_TREE_SHA:-}" && -n "${M_MAID_TREE:-}" ]]; then
    export UKI_MAID_TREE_SHA="$M_MAID_TREE"
  fi
  if [[ -z "${UKI_SUITE_TREE_SHA:-}" && -n "${M_SUITE_TREE:-}" ]]; then
    export UKI_SUITE_TREE_SHA="$M_SUITE_TREE"
  fi
  if [[ -z "${UKI_DIR_TREE_SHA:-}" && -n "${M_UKI_TREE:-}" ]]; then
    export UKI_DIR_TREE_SHA="$M_UKI_TREE"
  fi
  if [[ -z "${UKI_RSPAMD_SHA:-}" && -n "${M_RSPAMD_TREE:-}" ]]; then
    export UKI_RSPAMD_SHA="$M_RSPAMD_TREE"
  fi
  if [[ -n "${M_BOOTSTRAP_PUBKEY_SHA256:-}" && -z "${UKI_BOOTSTRAP_PUBKEY:-}" ]]; then
    echo "Notice: manifest was built with baked UKI_BOOTSTRAP_PUBKEY (sha256=${M_BOOTSTRAP_PUBKEY_SHA256})." >&2
    echo "        Pass UKI_BOOTSTRAP_PUBKEY=<hex-or-base64-pubkey> (matching that digest) to reproduce bit-for-bit." >&2
  fi
fi

case "$PROFILE" in
  mx|maid|edge|node) ;;
  *)
    echo "Unsupported profile: $PROFILE (expected mx, maid, edge, or node)" >&2
    exit 1
    ;;
esac

WORK_CTX="$(mktemp -d "${TMPDIR:-/tmp}/elektrine-uki-repro.XXXXXX")"
cleanup() {
  if [[ "$KEEP_CONTEXT" -eq 0 ]]; then
    rm -rf "$WORK_CTX"
  else
    echo "Preserved build context at: ${WORK_CTX}"
  fi
}
trap cleanup EXIT

mkdir -p "${WORK_CTX}/deploy/uki"
cp -a "${SCRIPT_DIR}/." "${WORK_CTX}/deploy/uki/"
rm -rf "${WORK_CTX}/deploy/uki/.git" "${WORK_CTX}/deploy/uki/out" "${WORK_CTX}/deploy/uki/vendor-context"

if [[ -d "${SCRIPT_DIR}/vendor-context" ]]; then
  cp -a "${SCRIPT_DIR}/vendor-context/." "${WORK_CTX}/"
elif [[ -d "${SCRIPT_DIR}/../../deploy/infra/templates" ]]; then
  # Running inside monorepo checkout.
  MONO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
  for rel in \
    deploy/infra/templates \
    deploy/host/etc \
    scripts/deploy/sync_mx_cert.sh \
    scripts/maid/elektrine-maid-agent.service \
    apps/elektrine/priv/security/servury_measured_releases.json \
    apps/elektrine/priv/security/vpsbg_measured_releases.json; do
    mkdir -p "${WORK_CTX}/$(dirname "$rel")"
    cp -a "${MONO_ROOT}/${rel}" "${WORK_CTX}/${rel}"
  done
else
  echo "Error: missing vendor-context/ (required for standalone reproduction outside monorepo)." >&2
  exit 1
fi

clone_or_copy_repo() {
  local name="$1"
  local url="$2"
  local ref="$3"
  local dest="${WORK_CTX}/${name}"
  if [[ -d "${SCRIPT_DIR}/../../${name}" && "${ELEKTRINE_FORCE_REMOTE_CLONE:-0}" != "1" ]]; then
    cp -a "${SCRIPT_DIR}/../../${name}" "$dest"
    rm -rf "${dest}/.git" "${dest}/target"
  else
    echo "Fetching ${url} (${ref}) -> ${name}"
    if [[ -n "$MANIFEST_PATH" && "$ref" == "main" ]]; then
      echo "WARNING: --manifest did not specify a pinned commit for ${name} and no --${name%%-*}-ref was passed; cloning floating 'main'." >&2
    fi
    git clone --depth 1 --branch "$ref" "$url" "$dest" 2>/dev/null || {
      git clone "$url" "$dest"
      if ! git -C "$dest" checkout "$ref"; then
        echo "ERROR: ref '${ref}' does not exist in ${url}. Pass --${name%%-*}-ref <ref> (a commit/tag present in ${url}) to override." >&2
        exit 1
      fi
    }
    local cloned_sha=""
    cloned_sha="$(git -C "$dest" rev-parse HEAD 2>/dev/null || true)"
    if [[ -n "$cloned_sha" ]]; then
      case "$name" in
        elektrine-mta) export UKI_MTA_COMMIT="${UKI_MTA_COMMIT:-$cloned_sha}" ;;
        maid-node) export UKI_MAID_COMMIT="${UKI_MAID_COMMIT:-$cloned_sha}" ;;
        elektrine-suite) export UKI_SUITE_COMMIT="${UKI_SUITE_COMMIT:-$cloned_sha}" ;;
      esac
    fi
    rm -rf "${dest}/.git"
  fi
}

clone_or_copy_repo "elektrine-mta" "$MTA_REPO" "$MTA_REF"
clone_or_copy_repo "maid-node" "$MAID_REPO" "$MAID_REF"
clone_or_copy_repo "elektrine-suite" "$SUITE_REPO" "$SUITE_REF"

mkdir -p "$OUT_DIR"
export UKI_DEBIAN_SNAPSHOT="${UKI_DEBIAN_SNAPSHOT:-20261201T000000Z}"
export UKI_BUILDER_DEBIAN_SNAPSHOT="${UKI_BUILDER_DEBIAN_SNAPSHOT:-${UKI_DEBIAN_SNAPSHOT}}"
export UKI_DEBIAN_SNAPSHOT_STRICT="${UKI_DEBIAN_SNAPSHOT_STRICT:-1}"
export UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT="${UKI_BUILDER_DEBIAN_SNAPSHOT_STRICT:-1}"

if [[ ! "${UKI_DEBIAN_SNAPSHOT}" =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo "Error: invalid UKI_DEBIAN_SNAPSHOT: ${UKI_DEBIAN_SNAPSHOT}" >&2
  exit 1
fi
if [[ ! "${UKI_BUILDER_DEBIAN_SNAPSHOT}" =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo "Error: invalid UKI_BUILDER_DEBIAN_SNAPSHOT: ${UKI_BUILDER_DEBIAN_SNAPSHOT}" >&2
  exit 1
fi

"${WORK_CTX}/deploy/uki/build.sh" --profile "$PROFILE" --out "$OUT_DIR"

BUILT_SHA="$(awk '{print $1}' "${OUT_DIR}/elektrine-${PROFILE}.efi.sha256")"
echo "Reproduced elektrine-${PROFILE}.efi SHA-256: ${BUILT_SHA}"

if [[ -n "$EXPECTED_SHA" ]]; then
  BUILT_SHA_LOWER="$(printf '%s' "$BUILT_SHA" | tr '[:upper:]' '[:lower:]')"
  EXPECTED_SHA_LOWER="$(printf '%s' "$EXPECTED_SHA" | tr '[:upper:]' '[:lower:]')"
  if [[ "$BUILT_SHA_LOWER" == "$EXPECTED_SHA_LOWER" ]]; then
    echo "MATCH: reproduced UKI matches published manifest SHA-256 bit-for-bit!"
  else
    echo "MISMATCH: expected ${EXPECTED_SHA}, built ${BUILT_SHA}" >&2
    exit 1
  fi
  if [[ -f "${OUT_DIR}/elektrine-${PROFILE}.manifest.json" && -n "$MANIFEST_PATH" ]]; then
    python3 - "$MANIFEST_PATH" "${OUT_DIR}/elektrine-${PROFILE}.manifest.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    expected = json.load(fh)
with open(sys.argv[2], "r", encoding="utf-8") as fh:
    built = json.load(fh)
for key in ("bootstrap_pubkey_sha256", "servury_expected_measurements", "vpsbg_expected_measurements"):
    if expected.get(key) is not None and built.get(key) != expected.get(key):
        raise SystemExit(f"MISMATCH: reproduced manifest field {key!r} diverges from published manifest")
print("MATCH: reproduced manifest measurements and bootstrap pubkey pin verified.")
PY
  fi
fi

if [[ -n "$OVMF_PATH" ]]; then
  if [[ ! -f "$OVMF_PATH" ]]; then
    echo "Error: --ovmf file not found: ${OVMF_PATH}" >&2
    exit 1
  fi
  ACTUAL_OVMF_SHA="$(sha256sum "$OVMF_PATH" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
  echo "Independent OVMF SHA-256: ${ACTUAL_OVMF_SHA}"
  if [[ -n "${M_OVMF_SHA256:-}" ]]; then
    EXPECTED_OVMF_SHA="$(printf '%s' "$M_OVMF_SHA256" | tr '[:upper:]' '[:lower:]')"
    if [[ "$ACTUAL_OVMF_SHA" != "$EXPECTED_OVMF_SHA" ]]; then
      echo "MISMATCH: OVMF SHA-256 (${ACTUAL_OVMF_SHA}) != manifest ovmf_sha256 (${EXPECTED_OVMF_SHA})" >&2
      exit 1
    fi
    echo "MATCH: OVMF SHA-256 matches published manifest."
  fi
  if command -v sev-snp-measure >/dev/null 2>&1; then
    MEASURED_LD="$(sev-snp-measure --mode snp --vcpus="$VCPUS" --vcpu-type="$VCPU_TYPE" --ovmf="$OVMF_PATH" --kernel="${OUT_DIR}/elektrine-${PROFILE}.efi" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
    echo "Independent sev-snp-measure (${VCPU_TYPE}, vcpus=${VCPUS}): ${MEASURED_LD}"
    if [[ -n "$MANIFEST_PATH" ]]; then
      python3 - "$MANIFEST_PATH" "$MEASURED_LD" "$VCPUS" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    manifest = json.load(fh)
measured = sys.argv[2].strip().lower()
vcpus = str(sys.argv[3])
known = set()
for table_key in ("servury_expected_measurements", "vpsbg_expected_measurements"):
    tbl = manifest.get(table_key) or {}
    if isinstance(tbl, dict):
        for rel_map in tbl.values():
            if isinstance(rel_map, dict) and vcpus in rel_map:
                known.add(str(rel_map[vcpus]).strip().lower())
if known and measured not in known:
    raise SystemExit(
        f"MISMATCH: independent sev-snp-measure ({measured}) is not in manifest expected measurements for vcpus={vcpus} ({sorted(known)})"
    )
if known:
    print(f"MATCH: independent sev-snp-measure matches manifest expected measurement for vcpus={vcpus}!")
PY
    fi
  else
    echo "Notice: install sev-snp-measure to compute independent SEV-SNP launch digest against ${OVMF_PATH}." >&2
  fi
else
  echo "Notice: --ovmf not provided; expected measurements in the manifest rely on provider pre-hashes in vendor-context." >&2
  echo "        Pass --ovmf /path/to/OVMF.fd to verify launch digests independently of Elektrine's vendor-context." >&2
fi
