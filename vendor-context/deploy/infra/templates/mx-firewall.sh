#!/usr/bin/env bash
set -euo pipefail
nft -c -f /etc/nftables.d/elektrine-mx-guard.nft
nft delete table inet elektrine_guard 2>/dev/null || true
nft -f /etc/nftables.d/elektrine-mx-guard.nft
