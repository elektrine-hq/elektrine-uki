#!/usr/bin/env bash
set -euo pipefail
nft -c -f /etc/nftables.d/elektrine-mx-guard.nft
# Atomic single-transaction replace (creates table if absent, flushes, then loads rules
# in one kernel commit with zero unfiltered window).
{
  printf 'table inet elektrine_guard {}\n'
  printf 'flush table inet elektrine_guard\n'
  cat /etc/nftables.d/elektrine-mx-guard.nft
} | nft -f -
