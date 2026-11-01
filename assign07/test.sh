#!/usr/bin/env bash
# One command from a clean checkout: fetch pinned dependencies, then run every
# unit, fuzz and invariant test with a gas report.
set -euo pipefail
cd "$(dirname "$0")"
forge soldeer install
forge test --gas-report "$@"
