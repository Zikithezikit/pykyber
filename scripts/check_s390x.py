#!/usr/bin/env python3
"""Checks that constant-time selects are not jumps in s390x wheels (SECURITY.md item 29).

usage: python scripts/check_s390x.py dist/*.whl   (needs `rustup component add llvm-tools`)

rustc compiles s390x for the z10 by default. The z10 has no load-on-condition instruction, so
a select became a jump over one or two instructions, and which way it went depended on a secret.
.cargo/config.toml asks for the z196, but a RUSTFLAGS variable would silently replace that
setting. So this reads the finished wheels: it fails if one of the functions below has a
conditional jump that skips a few instructions, or if it cannot find or read them."""

import pathlib
import re
import subprocess
import sys
import tempfile
import zipfile

# The inversion under the P-256 and P-384 key operations, and the decoding of an ML-KEM key.
FUNCTIONS = {
    "safegcd lincomb_int": re.compile(r"safegcd::SignedInt<\d+>>::lincomb_int"),
    "safegcd norm": re.compile(r"safegcd::SignedInt<\d+>>::norm"),
    "PolyVec::from_bytes": re.compile(r"PolyVec<\d+>>::from_bytes"),
}
# A select that became a jump skips one or two instructions, a loop or an error path more.
MOST_SKIPPED = 3
CONDITION = "o|no|e|ne|z|nz|h|nh|l|nl|he|nhe|le|nle|lh|nlh|m|nm|p|np"
CONDITIONAL_JUMP = re.compile(rf"^(jg?|cl?g?[ri]j)({CONDITION})$")
LABEL = re.compile(r"^[0-9a-f]+ <(.*)>:$")
INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$")


def objdump() -> str:
    sysroot = subprocess.run(
        ["rustc", "--print", "sysroot"], check=True, capture_output=True, text=True
    ).stdout.strip()
    found = sorted(pathlib.Path(sysroot).glob("lib/rustlib/*/bin/llvm-objdump"))
    if not found:
        sys.exit("llvm-objdump is missing: run `rustup component add llvm-tools`")
    return str(found[0])


def functions(library: pathlib.Path) -> dict[str, list[tuple[int, str, str]]]:
    """The instructions of every function: address, name and operands."""
    listing = subprocess.run(
        [objdump(), "-d", "--demangle", "--no-show-raw-insn", str(library)],
        check=True, capture_output=True, text=True,
    ).stdout
    result: dict[str, list[tuple[int, str, str]]] = {}
    body: list[tuple[int, str, str]] = []
    for line in listing.splitlines():
        if label := LABEL.match(line):
            body = result.setdefault(label[1], [])
        elif instruction := INSTRUCTION.match(line):
            body.append((int(instruction[1], 16), instruction[2], instruction[3]))
    return result


def short_jumps(body: list[tuple[int, str, str]]) -> list[str]:
    position = {address: index for index, (address, _, _) in enumerate(body)}
    found = []
    for index, (address, name, operands) in enumerate(body):
        if not CONDITIONAL_JUMP.match(name):
            continue
        # For some processors llvm-objdump writes "<function+0x1a>" after the target.
        targets = re.findall(r"0x([0-9a-f]+)", operands.split("<")[0])
        if not targets:
            found.append(f"{address:x} {name} (cannot read the target)")
        elif 0 < position.get(int(targets[-1], 16), 0) - index - 1 <= MOST_SKIPPED:
            found.append(f"{address:x} {name}")
    return found


def problems(wheel: str) -> list[str]:
    with tempfile.TemporaryDirectory() as folder, zipfile.ZipFile(wheel) as archive:
        name = next(n for n in archive.namelist() if n.endswith(".so"))
        code = functions(pathlib.Path(archive.extract(name, folder)))
    result = []
    for title, pattern in FUNCTIONS.items():
        bodies = {name: body for name, body in code.items() if body and pattern.search(name)}
        if not bodies:
            result.append(f"{title}: not found")
        for name, body in bodies.items():
            if jumps := short_jumps(body):
                result.append(f"{name}: {len(jumps)} short jumps, at {', '.join(jumps[:4])}")
    return result


def main() -> int:
    if not sys.argv[1:]:
        sys.exit(__doc__)
    failed = False
    for wheel in sys.argv[1:]:
        found = problems(wheel)
        failed = failed or bool(found)
        print(f"{wheel}: {'FAILED' if found else 'no short jumps in the checked functions'}")
        for line in found:
            print(f"  {line}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
