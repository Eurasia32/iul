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
VECTOR_SRC_DIR = ROOT / "crates/asbestos/vector/src"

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
ALLOWED_VECTOR_LINES = {'#include "vector.h"', ".text"}


def strip_comments(text: str) -> str:
    # Preserve line count when stripping /* ... */ so reported line numbers match.
    text = BLOCK_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    return LINE_COMMENT_RE.sub("", text)


def rust_string_literals(src: str) -> list[tuple[int, str]]:
    """Extract string literals from Rust source without letting `//` inside
    strings corrupt quote parity or letting comments hide literals."""
    out: list[tuple[int, str]] = []
    i = 0
    n = len(src)
    line = 1
    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            i += 1
        elif ch == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i + 2)
            i = n if nl == -1 else nl
        elif ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "\n":
                    line += 1
                    i += 1
                elif src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
        elif ch == "r" and i + 1 < n and src[i + 1] in '#"':
            # Raw string literal r###"..."###
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            if j < n and src[j] == '"':
                hashes = j - (i + 1)
                start_line = line
                i = j + 1
                end_seq = '"' + "#" * hashes
                end = src.find(end_seq, i)
                if end == -1:
                    break
                content = src[i:end]
                line += content.count("\n")
                out.append((start_line, content))
                i = end + len(end_seq)
            else:
                i += 1
        elif ch == '"':
            start_line = line
            i += 1
            buf: list[str] = []
            while i < n:
                c = src[i]
                if c == "\\":
                    if i + 1 < n:
                        nxt = src[i + 1]
                        if nxt == "n":
                            buf.append("\n")
                            i += 2
                        elif nxt == "t":
                            buf.append("\t")
                            i += 2
                        elif nxt == "r":
                            buf.append("\r")
                            i += 2
                        elif nxt == "0":
                            buf.append("\0")
                            i += 2
                        elif nxt == "x" and i + 3 < n:
                            try:
                                buf.append(chr(int(src[i + 2 : i + 4], 16)))
                                i += 4
                            except ValueError:
                                buf.append(nxt)
                                i += 2
                        elif nxt == "u" and i + 2 < n and src[i + 2] == "{":
                            end_brace = src.find("}", i + 3)
                            if end_brace != -1:
                                hex_str = src[i + 3 : end_brace].replace("_", "")
                                try:
                                    buf.append(chr(int(hex_str, 16)))
                                    i = end_brace + 1
                                    continue
                                except (ValueError, OverflowError):
                                    pass
                            buf.append(nxt)
                            i += 2
                        elif nxt == "\n":
                            line += 1
                            i += 2
                        else:
                            buf.append(nxt)
                            i += 2
                    else:
                        i += 1
                elif c == '"':
                    i += 1
                    break
                else:
                    if c == "\n":
                        line += 1
                    buf.append(c)
                    i += 1
            out.append((start_line, "".join(buf)))
        elif ch == "'" and i + 2 < n:
            # Skip char literal `'x'` or `'\x'`, avoiding lifetime `'a`.
            if src[i + 1] == "\\":
                end = src.find("'", i + 2)
                if end != -1 and end - i <= 10 and "\n" not in src[i:end]:
                    i = end + 1
                    continue
            elif src[i + 2] == "'":
                i += 3
                continue
            i += 1
        else:
            i += 1
    return out


def check_text_lines(rel: pathlib.Path, lineno: int, text: str, findings: list[str], *, allow_vector_preamble: bool = False) -> None:
    cleaned = strip_comments(text)
    for offset, line in enumerate(cleaned.splitlines()):
        stripped = line.strip()
        if allow_vector_preamble and stripped in ALLOWED_VECTOR_LINES:
            continue
        for match in DIRECTIVE_RE.finditer(line):
            directive = match.group(1)
            arg = match.group(2).strip()
            if directive.lower() == "arch" and arg.lower() in ALLOWED_ARCH:
                continue
            suffix = f" {arg}" if arg else ""
            findings.append(
                f"{rel}:{lineno + offset}: forbidden directive '.{directive}{suffix}' "
                "bypasses the armv8-a+crypto host ISA floor"
            )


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
        check_text_lines(path.relative_to(ROOT), 1, path.read_text(encoding="utf-8"), findings)

    # The vector gadgets are written from a list, by its text, which the assembler checks
    # like any other -- unless the text is not a mnemonic. Scan every Rust source under
    # `crates/asbestos/vector/src` with a real lexer so `//` inside strings never breaks
    # quote parity and substring exemptions cannot hide directives.
    vector_files = sorted(VECTOR_SRC_DIR.rglob("*.rs"))
    assert vector_files, f"no Rust files found in {VECTOR_SRC_DIR}"
    saw_mnemonic = False
    for path in vector_files:
        rel = path.relative_to(ROOT)
        for lineno, text in rust_string_literals(path.read_text(encoding="utf-8")):
            if text.startswith("fmaxnm"):
                saw_mnemonic = True
            check_text_lines(rel, lineno, text, findings, allow_vector_preamble=True)
    assert saw_mnemonic, f"no instructions found in {VECTOR_SRC_DIR}"

    if findings:
        for f in findings:
            print(f, file=sys.stderr)
        return 1

    # Self-check escape decoding so escaped directives (e.g. `\x2einst` or
    # `\u{2e}arch_extension`) can never silently bypass this gate.
    for sample in (r'"\x2einst 0xd503201f"', r'"\u{2e}arch_extension crc"'):
        probe: list[str] = []
        for lno, lit in rust_string_literals(sample):
            check_text_lines(pathlib.Path("<self-check>"), lno, lit, probe, allow_vector_preamble=True)
        assert probe, f"self-check failed to catch escaped directive in {sample}"

    print(f"gadget-isa-floor: {asm_count} .S files + {len(vector_files)} vector .rs files clean (floor: armv8-a+crypto)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
