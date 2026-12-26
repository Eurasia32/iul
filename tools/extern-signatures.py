#!/usr/bin/env python3
"""A Rust `extern "C"` declaration that disagrees with the C it names.

A crate that needs a C function declares it by hand:

    unsafe extern "C" {
        fn rusage_get_thread() -> Rusage;
    }

and **nothing checks that against the C**. The Rust compiler believes the
declaration, the C compiler never sees it, and the linker matches on the name
alone. So when the C side changes shape the call still links and passes whatever
happens to be in the argument registers.

That is not hypothetical. `rusage_get_thread` went from returning a struct to
filling a caller's on 2026-08-31, and `crates/kernel/timecalls` kept the old
declaration: every `clock_gettime(CLOCK_THREAD_CPUTIME_ID)` wrote through a
register that held nothing, and the emulator took `SIGSEGV` at `fault addr 0x1`.
The guest suite caught it; nothing before the guest suite did.

**Generating beats checking**, as everywhere else here: a crate whose `build.rs`
runs bindgen over the header cannot have this defect at all. This finds the ones
that declare by hand — there are a lot, because most of these are one or two
symbols and a whole bindgen pass is a heavy answer to that.

## What it compares

The **argument count**, and whether the return is a value or nothing. Types are
deliberately not compared: `c_int` against `int` and `*mut c_void` against
`struct mem *` are the same thing spelled differently, and a checker that
insisted would be noise. Arity is what goes wrong when a signature changes, and
it is what happened above.

**`iul.h` is the exception, since 2026-12-25**, because nothing else looks at it
and it is what an embedder compiles against. There the return and every
parameter are compared by what the ABI makes of them -- a width, a `bool`, a
pointer, a struct, nothing -- and a parameter that is a function pointer by its
own signature, typedef or not. So are the function pointers in the two structs
of them. `native_abort_func` was `void (*)(const char *)` there and
`fn(c_int) -> bool` here: one argument on both sides, and an embedder that
printed the string it was promised would have read address 9.

A name it cannot find a prototype for is skipped, not reported. A missing one is
`dead_exports`' question rather than this one.

## The other side of it, since 2026-09-01

A declaration does not have to name *C*. As the migration proceeds, one crate
increasingly declares a function another **crate** exports — `signalcalls`
declares `signal_kill_task_for_rs`, which `signaldeliver` defines — and that
pair is checked by nothing at all: there is no header, so the C search above
finds nothing and the name was skipped.

So the definitions this compares against are C prototypes *and* Rust
`#[unsafe(no_mangle)] extern "C" fn` definitions. A name defined on both sides
is a C prototype, and the C wins: that is the case the tool was written for.
"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# A declaration whose C prototype this cannot read, with the reason.
ALLOWED: dict[str, str] = {}

SKIP_DIRS = {"build", "target", "offload_tests"}


def tracked(pattern: str) -> list[Path]:
    """Source files, from `rg --files`, which honours `.gitignore`.

    Not `Path.glob("**/*.c")`: the filter above runs *after* the walk, so the
    walk still descended into `target/` and every `build*/` — tens of thousands
    of files, and most of this test's runtime. `tools/ops-table-pairs.py` had
    the same shape and went from 21 seconds to 0.15 with the same change; it
    was timing out at 30 whenever the machine was doing anything else.

    `SKIP_DIRS` stays, because `offload_tests` is tracked and `.gitignore`
    would not exclude a build directory somebody made outside the pattern.
    """
    out = subprocess.run(
        ["rg", "--files", "-g", pattern],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout.split()
    return sorted(ROOT / p for p in out)


def c_prototypes() -> dict[str, int]:
    """`name -> argument count` for every C prototype in the tree.

    A prototype is a declaration or a definition; both give the arity. `void` as
    the only parameter is zero arguments, and a variadic `...` counts as one
    more than the fixed ones — which is enough for the comparison, because a
    Rust declaration of a variadic spells it `...` too.
    """
    out: dict[str, int] = {}
    pattern = re.compile(
        r"^[A-Za-z_][\w \t*]*?[\s*]([A-Za-z_]\w*)\s*\(([^;{]*)\)\s*[;{]",
        re.MULTILINE,
    )
    for path in tracked("*.h") + tracked("*.c"):
        if SKIP_DIRS & set(path.parts):
            continue
        text = path.read_text(errors="replace")
        text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
        text = re.sub(r"//[^\n]*", " ", text)
        for m in pattern.finditer(text):
            name, args = m.group(1), m.group(2).strip()
            if name in ("if", "for", "while", "switch", "return", "sizeof"):
                continue
            n = 0 if args in ("", "void") else top_level_commas(args) + 1
            # A name defined twice with different arity is a macro or a
            # platform split; the first one wins and a disagreement between
            # them is not this tool's question.
            out.setdefault(name, n)
    return out


def top_level_commas(s: str) -> int:
    """Commas outside parentheses, so a function-pointer parameter counts once."""
    depth, n = 0, 0
    for c in s:
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif c == "," and depth == 0:
            n += 1
    return n


def rust_externs(path: Path):
    """`(name, argument count, line)` for each fn in an `extern "C"` block."""
    text = path.read_text(errors="replace")
    out = []
    for m in re.finditer(r'(?:unsafe\s+)?extern\s+"C"\s*\{', text):
        depth, i = 0, m.end() - 1
        while i < len(text):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = text[m.end() : i]
        for fn in re.finditer(r"\bfn\s+(\w+)\s*\(", body):
            args, depth2, j = "", 0, fn.end() - 1
            while j < len(body):
                if body[j] == "(":
                    depth2 += 1
                elif body[j] == ")":
                    depth2 -= 1
                    if depth2 == 0:
                        break
                args += body[j]
                j += 1
            # Rust allows a trailing comma in a multi-line argument list and C
            # does not, so counting commas without stripping it reports every
            # multi-line declaration as one argument too many. The first
            # version of this tool did, and its seven findings were all that.
            args = args[1:].strip().rstrip(",").strip()
            n = 0 if args == "" else top_level_commas(args) + 1
            line = text[: m.end() + fn.start()].count("\n") + 1
            out.append((fn.group(1), n, line))
    return out


def cfg_test_spans(text: str) -> list[tuple[int, int]]:
    """Where each `#[cfg(test)] mod ... { ... }` starts and ends.

    A definition inside one is **not an interface**: it cannot be linked into
    `libiul.a`, and its only job is to give a test binary a symbol so that the
    crate can be tested at all. `crates/kernel/syscalltable` is the case that
    made this necessary — its 204 stubs are deliberately zero-argument, because
    giving each its real signature would be a second hand-written copy of what
    `build.rs` generates precisely so that there is only one.
    """
    spans = []
    for m in re.finditer(r"#\[cfg\(test\)\]", text):
        brace = text.find("{", m.end())
        if brace < 0:
            continue
        # Only a module: a `#[cfg(test)]` on a function has no definitions
        # under it that this would otherwise read.
        head = text[m.end() : brace]
        if "mod " not in head:
            continue
        depth, i = 0, brace
        while i < len(text):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        spans.append((m.start(), i))
    return spans


def rust_definitions() -> dict[str, tuple[int, str]]:
    """`name -> (argument count, where)` for each `#[no_mangle] extern "C" fn`.

    These are the exports one crate offers another. Their arity is as
    load-bearing as a C prototype's and nothing else compares it.

    A definition inside a `#[cfg(test)]` module is skipped; see
    [`cfg_test_spans`].
    """
    out: dict[str, tuple[int, str]] = {}
    pattern = re.compile(
        r'#\[(?:unsafe\()?no_mangle\)?\]\s*'
        r'(?:pub\s+)?(?:unsafe\s+)?extern\s+"C"\s+fn\s+(\w+)\s*\(',
        re.MULTILINE,
    )
    for path in sorted(ROOT.glob("crates/**/*.rs")):
        if SKIP_DIRS & set(path.parts):
            continue
        text = path.read_text(errors="replace")
        skip = cfg_test_spans(text)
        for m in pattern.finditer(text):
            if any(lo <= m.start() <= hi for lo, hi in skip):
                continue
            args, depth, j = "", 0, m.end() - 1
            while j < len(text):
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                args += text[j]
                j += 1
            args = args[1:].strip().rstrip(",").strip()
            n = 0 if args == "" else top_level_commas(args) + 1
            line = text[: m.start()].count("\n") + 1
            out.setdefault(m.group(1), (n, f"{path.relative_to(ROOT)}:{line}"))
    return out


# ---- iul.h, by type --------------------------------------------------------

HEADER = ROOT / "iul.h"

# What a scalar is to the ABI: its width, or that it is a `bool`. Not its sign,
# which changes no register.
C_SCALARS = {
    "void": "nothing", "bool": "bool", "va_list": "pointer",
    "char": "8", "int8_t": "8", "uint8_t": "8", "int16_t": "16", "uint16_t": "16",
    "int": "32", "unsigned": "32", "int32_t": "32", "uint32_t": "32",
    "int64_t": "64", "uint64_t": "64", "size_t": "64", "ssize_t": "64",
}
RUST_SCALARS = {
    "()": "nothing", "!": "nothing", "c_void": "nothing", "bool": "bool",
    "c_char": "8", "i8": "8", "u8": "8", "i16": "16", "u16": "16",
    "c_int": "32", "c_uint": "32", "i32": "32", "u32": "32",
    "i64": "64", "u64": "64", "isize": "64", "usize": "64",
}


class Unread(Exception):
    """A type this cannot place, which is a gap here and not a pass."""


def split_top(s: str) -> list[str]:
    """`s` at its commas outside every bracket, the last one optional."""
    out, depth, at = [], 0, 0
    for i, c in enumerate(s):
        if c in "([{<":
            depth += 1
        elif c in ")]}" or (c == ">" and s[i - 1] != "-"):
            depth -= 1
        elif c == "," and depth == 0:
            out.append(s[at:i])
            at = i + 1
    out.append(s[at:])
    return [p.strip() for p in out if p.strip()]


def to_close(s: str, at: int) -> int:
    """Where the parenthesis opened at `at` closes."""
    depth = 0
    for i in range(at, len(s)):
        depth += {"(": 1, ")": -1}.get(s[i], 0)
        if depth == 0:
            return i
    raise Unread(s[at : at + 40])


def signature(returns: str, params: list[str]) -> str:
    return f"fn({', '.join(params)}) -> {returns}"


def c_params(s: str, typedefs: dict[str, str]) -> list[str]:
    return [] if s.strip() in ("", "void") else [c_type(p, typedefs) for p in split_top(s)]


def c_type(decl: str, typedefs: dict[str, str]) -> str:
    """The class of a C declaration, with or without the name it declares."""
    decl = decl.strip()
    if decl == "...":
        return decl
    pointer = re.match(r"(.*?)\(\s*\*\s*\w*\s*\)\s*\(", decl, re.S)
    if pointer:
        end = to_close(decl, pointer.end() - 1)
        return signature(c_type(pointer.group(1), typedefs), c_params(decl[pointer.end() : end], typedefs))
    if "*" in decl or "[" in decl:
        return "pointer"
    words = [w for w in decl.split() if w not in ("const", "extern", "static", "_Noreturn")]
    if words[0] in ("struct", "enum"):
        # An enum is an `int` or an `unsigned`, whichever fits.
        return "struct" if words[0] == "struct" else "32"
    kind = typedefs.get(words[0]) or C_SCALARS.get(words[0])
    if kind is None:
        raise Unread(decl)
    return kind


def read_header() -> tuple[dict[str, tuple[str, str]], dict[str, list[tuple[str, str]]]]:
    """`iul.h`'s functions as `name -> (signature, as written)`, and its structs
    of function pointers as `name -> [(field, class)]`."""
    text = HEADER.read_text()
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    # What an Apple compiler sees: a block is an object, so a pointer.
    text = re.sub(r"#ifdef __BLOCKS__\n(.*?)#else\n.*?#endif", r"\1", text, flags=re.S)
    text = re.sub(r"^\s*#(?:[^\n]*\\\n)*[^\n]*$", "", text, flags=re.M)

    typedefs: dict[str, str] = {}
    for m in re.finditer(r"typedef\s+([^;{}]+);", text):
        decl = m.group(1)
        block = re.search(r"\(\s*\^\s*(\w+)\s*\)", decl)
        pointer = re.search(r"\(\s*\*\s*(\w+)\s*\)", decl)
        if block:
            typedefs[block.group(1)] = "pointer"
        else:
            name = pointer.group(1) if pointer else decl.split()[-1]
            typedefs[name] = c_type(decl, typedefs)

    structs = {}
    for m in re.finditer(r"struct\s+(\w+)\s*\{([^{}]*)\}\s*;", text):
        fields = [f.strip() for f in m.group(2).split(";") if f.strip()]
        if any("(" in f for f in fields):
            name = lambda f: re.search(r"\(\s*\*\s*(\w+)", f) or re.search(r"(\w+)\s*(?:\[[^]]*\])?$", f)
            structs[m.group(1)] = [(name(f).group(1), c_type(f, typedefs)) for f in fields]

    functions = {}
    body = re.sub(r"\{[^{}]*\}", ";", text)
    for m in re.finditer(r"(?:^|;)\s*((?:\w+[\s*]+)+?)(\w+)\s*\(", body):
        if m.group(1).split()[0] in ("typedef", "static", "return"):
            continue
        end = to_close(body, m.end() - 1)
        written = " ".join(body[m.start(1) : end + 1].split())
        params = c_params(body[m.end() : end], typedefs)
        functions[m.group(2)] = (signature(c_type(m.group(1) + "x", typedefs), params), written)
    return functions, structs


class RustTypes:
    """The `type` aliases of the tree, looked up from the file that uses one."""

    def __init__(self) -> None:
        self.by_name: dict[str, list[tuple[Path, str]]] = {}
        self.text: dict[Path, str] = {}
        self.structs: set[str] = set()
        self.exported: dict[str, tuple[Path, int]] = {}
        for path in sorted(ROOT.glob("crates/**/*.rs")):
            if SKIP_DIRS & set(path.parts):
                continue
            text = re.sub(r"//[^\n]*", "", path.read_text(errors="replace"))
            self.text[path] = text
            for m in re.finditer(r"\btype\s+(\w+)\s*=\s*([^;]+);", text):
                self.by_name.setdefault(m.group(1), []).append((path, m.group(2)))
            self.structs.update(re.findall(r"\bstruct\s+(\w+)", text))
            for m in re.finditer(r'\bextern\s+"C"\s+fn\s+(\w+)\s*\(', text):
                if "no_mangle" in text[max(0, m.start() - 400) : m.start()]:
                    self.exported.setdefault(m.group(1), (path, m.end()))

    def alias(self, name: str, user: Path) -> tuple[Path, str] | None:
        """The nearest: this file's, this crate's, or the only one there is."""
        found = self.by_name.get(name, [])
        crate = next((p for p in user.parents if (p / "Cargo.toml").exists()), user.parent)
        for near in (lambda p: p == user, lambda p: crate in p.parents, lambda p: True):
            some = [f for f in found if near(f[0])]
            if some and len({d for _, d in some}) == 1:
                return some[0]
        return None

    def kind(self, ty: str, user: Path) -> str:
        ty = " ".join(ty.split())
        ty = re.sub(r"^Option\s*<(.*?),?\s*>$", r"\1", ty).strip()
        if ty.startswith(("*const", "*mut", "&")):
            return "pointer"
        fn = re.match(r'(?:unsafe )?(?:extern "C" )?fn\s*\(', ty)
        if fn:
            end = to_close(ty, fn.end() - 1)
            params = [re.sub(r"^\w+\s*:\s*(?!:)", "", p) for p in split_top(ty[fn.end() : end])]
            returns = ty[end + 1 :].strip().removeprefix("->").strip() or "()"
            return signature(self.kind(returns, user), [self.kind(p, user) for p in params])
        name = ty.split("::")[-1]
        if name in RUST_SCALARS:
            return RUST_SCALARS[name]
        alias = self.alias(name, user)
        if alias:
            return self.kind(alias[1], alias[0])
        if name in self.structs:
            return "struct"
        raise Unread(ty)

    def function(self, name: str) -> tuple[str, str] | None:
        """`(signature, where)` of the exported function `name`."""
        if name not in self.exported:
            return None
        path, at = self.exported[name]
        text = self.text[path]
        end = to_close(text, at - 1)
        params = [p.split(":", 1)[1] for p in split_top(text[at:end])]
        returns = re.match(r"\s*->\s*([^{]+?)\s*(?:where\b|\{)", text[end + 1 :])
        kinds = [self.kind(p, path) for p in params]
        written = path.read_text(errors="replace")
        line = written[: written.find(f"fn {name}(")].count("\n") + 1
        return (
            signature(self.kind(returns.group(1) if returns else "()", path), kinds),
            f"{path.relative_to(ROOT)}:{line}",
        )

    def fields(self, name: str) -> tuple[list[tuple[str, str]], str] | None:
        """The fields of the `#[repr(C)]` struct a C one is, by name: the same,
        less its case and its underscores."""
        plain = lambda s: s.replace("_", "").lower()
        for path, text in self.text.items():
            for m in re.finditer(r"\bstruct\s+(\w+)\s*\{([^{}]*)\}", text):
                if plain(m.group(1)) != plain(name) or "repr(C)" not in text[max(0, m.start() - 200) : m.start()]:
                    continue
                fields = [re.sub(r"^(#\[[^]]*\]\s*)*pub\s+", "", f).split(":", 1) for f in split_top(m.group(2))]
                return [(f.strip(), self.kind(t, path)) for f, t in fields], str(path.relative_to(ROOT))
        return None


def header_findings() -> tuple[int, list[str]]:
    """What `iul.h` and the Rust behind it disagree about, and how many
    declarations were compared."""
    functions, structs = read_header()
    rust = RustTypes()
    compared, out = 0, []
    for name, (want, written) in functions.items():
        have = rust.function(name)
        # `iul_printk` and `die` are two instructions of assembly, and a name
        # with nothing behind it at all is `header-symbols.py`'s.
        if have is None:
            continue
        compared += 1
        if have[0] != want:
            out.append(f"{have[1]}: {name}\n      iul.h: {written};\n      is    {want}\n      here  {have[0]}")
    for name, want in structs.items():
        have = rust.fields(name)
        if have is None:
            out.append(f"iul.h: struct {name} holds function pointers and no #[repr(C)] struct here is it")
            continue
        compared += 1
        if have[0] != want:
            from itertools import zip_longest
            for a, b in zip_longest(want, have[0]):
                if a != b:
                    out.append(f"{have[1]}: struct {name}: {a} in iul.h and {b} here")
                    break
    return compared, out


def main() -> int:
    protos = c_prototypes()
    rust_defs = rust_definitions()
    findings = []
    checked = 0

    for path in sorted(ROOT.glob("crates/**/*.rs")):
        if SKIP_DIRS & set(path.parts):
            continue
        for name, n, line in rust_externs(path):
            if name in ALLOWED:
                continue
            # A C prototype wins over a Rust definition of the same name: that
            # is the case this was written for, and a Rust `extern "C"` shim
            # beside a C one is the same function.
            if name in protos:
                want, where = protos[name], "C"
            elif name in rust_defs:
                want, where = rust_defs[name][0], rust_defs[name][1]
                # A crate does not declare its own exports.
                if rust_defs[name][1].startswith(str(path.relative_to(ROOT))):
                    continue
            else:
                continue
            checked += 1
            if want != n:
                findings.append(
                    (f"{path.relative_to(ROOT)}:{line}", name, n, want, where)
                )

    # The other direction, and the one this tree now has most of: a C prototype
    # whose *definition* is a Rust `#[no_mangle] extern "C" fn`. Nothing else
    # compares those either -- the syscall table casts every entry to
    # `syscall_t`, so even a `sys_*` gets no check from the compiler -- and
    # `fs/real.h` had been declaring `realfs_rename` with three parameters since
    # the fourth was added. No C called it; a C caller would have compiled the
    # three-argument call and left `flags` to whatever was in the register.
    for name, (n, where) in sorted(rust_defs.items()):
        if name in ALLOWED or name not in protos:
            continue
        checked += 1
        if protos[name] != n:
            findings.append((where, name, n, protos[name], "C"))

    print(f"{checked} hand-written extern declarations with a definition to compare")
    print(f"{len(findings)} that disagree about how many arguments there are")
    in_header, wrong = header_findings()
    print(f"{in_header} declarations of iul.h compared by type, {len(wrong)} that disagree")
    if in_header < 50:
        print("iul.h declares more than that: this has stopped reading it.")
        return 1
    if wrong:
        print()
        for w in wrong:
            print(f"  {w}")
        print()
        print("An embedder compiled against the header passes, or reads, something")
        print("else. The one to change is the one no embedder can be relying on.")
    if not findings:
        return 1 if wrong else 0
    print()
    for at, name, rust, want, where in findings:
        print(f"  {at}: {name} takes {rust} here and {want} in {where}")
    print()
    print("The linker matches on the name alone, so the call compiles and")
    print("passes whatever is in the argument registers. Fix the declaration,")
    print("or generate it -- a build.rs running bindgen over the header cannot")
    print("have this defect at all.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
