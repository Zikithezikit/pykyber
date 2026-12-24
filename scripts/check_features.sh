#!/usr/bin/env bash
# The curve crates multiply in constant time only without their table features
# (SECURITY.md item 21): `precomputed-tables` of p256, p384 and
# curve25519-dalek, and `basepoint-table` of primeorder under it. Fails if a
# dependency of the wheel turns one on, for any target.
set -euo pipefail

tree=$(cargo tree --locked --target all -e features,no-dev)
if grep -E 'feature "(precomputed-tables|basepoint-table)"' <<<"$tree"; then
    echo "a table feature of the curve crates is on, see SECURITY.md item 21" >&2
    exit 1
fi

# cpufeatures before 0.3.2 took one of the AES and PMULL flags for both on
# aarch64 Linux and Android (SECURITY.md item 29). Cargo.toml does not name it.
if grep -E 'cpufeatures v0\.([0-2]\.[0-9]+|3\.[01])( |$)' <<<"$tree"; then
    echo "cpufeatures is older than 0.3.2, see SECURITY.md item 29" >&2
    exit 1
fi
