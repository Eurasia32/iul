#!/usr/bin/env python3
"""Ensure gadget assembly stays within the iOS 13 Apple A9 ISA floor.

`crates/asbestos/gadgets/build.rs` passes `-march=armv8-a+crypto` (ARMv8.0-A +
AdvSIMD + AES/SHA1/SHA256; no CRC32, LSE, SHA3 or SHA512). The assembler enforces
that floor only as long as no source file bypasses it with `.inst` (raw opcodes),
`.arch_extension`, `.cpu`, or a wider `.arch` directive.

Both bypasses shipped real bugs before 2026-12-02: `.inst` for SHA-512 (SIGILL on
Apple A9-A12, e.g. iPad mini 5) and `.arch_extension crc` for CRC32 (SIGILL on Apple
A9).
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
GADGET_DIR = ROOT / "asbestos/guest-arm64/gadgets-aarch64"
BUILD_RS = ROOT / "crates/asbestos/gadgets/build.rs"
VECTOR_LIST = ROOT / "crates/asbestos/vector/src/lib.rs"

BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
LINE_COMMENT_RE = re.compile(r"//[^\n]*")
DIRECTIVE_RE = re.compile(
    r"(?:^|[;\s:])\.("
    r"inst(?:\.[nw])?|arch_extension|arch|cpu|"
    r"byte|short|hword|2byte|word|long|int|4byte|quad|xword|8byte|octa|incbin"
    r")\b([^\n;]*)",
    re.IGNORECASE,
)

ALLOWED_ARCH = {"armv8-a+crypto"}


def strip_comments(text: str) -> str:
    # Preserve line count when stripping /* ... */ so reported line numbers match.
    text = BLOCK_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    return LINE_COMMENT_RE.sub("", text)


def main() -> int:
    files = sorted(GADGET_DIR.glob("*.S")) + sorted(GADGET_DIR.glob("*.h"))
    generic_h = ROOT / "asbestos/guest-arm64/gadgets-generic.h"
    if generic_h.exists():
        files.append(generic_h)

    asm_count = sum(1 for f in files if f.suffix == ".S")
    assert asm_count >= 6, f"expected >= 6 gadget .S files in {GADGET_DIR}, found {asm_count}"

    findings: list[str] = []

    build_rs_text = strip_comments(BUILD_RS.read_text(encoding="utf-8"))
    if '"-march=armv8-a+crypto"' not in build_rs_text:
        findings.append(
            f"{BUILD_RS.relative_to(ROOT)}: missing -march=armv8-a+crypto floor flag"
        )

    for path in files:
        cleaned = strip_comments(path.read_text(encoding="utf-8"))
        for lineno, line in enumerate(cleaned.splitlines(), 1):
            for match in DIRECTIVE_RE.finditer(line):
                directive = match.group(1)
                arg = match.group(2).strip()
                if directive.lower() == "arch" and arg.lower() in ALLOWED_ARCH:
                    continue
                rel = path.relative_to(ROOT)
                suffix = f" {arg}" if arg else ""
                findings.append(
                    f"{rel}:{lineno}: forbidden directive '.{directive}{suffix}' "
                    "bypasses the armv8-a+crypto host ISA floor"
                )

    # The vector gadgets are written from a list, by its text, which the assembler checks
    # like any other -- unless the text is not a mnemonic.
    listed = VECTOR_LIST.read_text(encoding="utf-8")
    texts = re.findall(r'"((?:[^"\\]|\\.)*)"', LINE_COMMENT_RE.sub("", listed))
    assert any(t.startswith("fmaxnm") for t in texts), f"no instructions found in {VECTOR_LIST}"
    for text in texts:
        if DIRECTIVE_RE.search(text) and "vector.S" not in text and "#include" not in text:
            findings.append(f"{VECTOR_LIST.relative_to(ROOT)}: forbidden directive in {text!r}")

    if findings:
        for f in findings:
            print(f, file=sys.stderr)
        return 1

    print(f"gadget-isa-floor: {asm_count} .S files clean (floor: armv8-a+crypto)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
