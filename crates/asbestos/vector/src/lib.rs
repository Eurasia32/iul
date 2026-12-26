//! The vector and floating-point instructions that are a gadget by themselves.
//!
//! The host is the guest's architecture, so nearly every one of these is done by the
//! instruction itself: load the registers it reads out of the frame, run it on the
//! host's `v0` to `v3`, store what it wrote. What differs from one to the next is
//! that one instruction and how many registers it has. So the gadgets are not
//! written; they are a list, and this is it:
//!
//! - [`table`] says each instruction as the assembler does and as the decoder sees
//!   it, with its registers set aside, and what [`Shape`] it has;
//! - `crates/asbestos/gadgets`' build script writes `vector.S` from it, a gadget for
//!   an entry, by the macro of its shape in `vector.h`;
//! - `crates/asbestos/gen` looks an instruction up in it ([`Index`]). What is not
//!   there is not an instruction, or is one made of several.
//!
//! **The text is what is assembled, and never `.inst`**: the assembler is what holds
//! these to the oldest host's instruction set (`tools/gadget-isa-floor.py`). That the
//! word beside it is the same instruction is checked by
//! `crates/asbestos/dispatch/tests/vector_words.rs`, on what was assembled.
//!
//! Until 2026-12-26 each of these was written out, in 11,000 lines: a gadget got
//! register numbers, a size and a width, found its registers and branched on the
//! other two every time, and some thirty of them then did by a loop over the lanes
//! what the host has an instruction for.

/// What a gadget loads and stores around its instruction. The macros of `vector.h`
/// have these names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shape {
    /// `v0` from `v1`.
    One,
    /// The same, and what was in `v0` is an operand too.
    OneKept,
    /// `v0` from `v1` and `v2`.
    Two,
    TwoKept,
    /// `v0` from `v1`, `v2` and `v3`.
    Three,
    /// `x10` from `v1`.
    ToGeneral,
    /// `v0` from `x10`.
    FromGeneral,
    /// The flags from `v1` and `v2`.
    Compare,
    /// The flags from `v1`.
    CompareZero,
    /// `v0` from `v1`, and `v2` with an immediate in every byte. An instruction that
    /// is here is another gadget's as well, so nothing is looked up as one of these:
    /// see [`Index::by_amount`].
    ByAmount,
}

impl Shape {
    /// All of them, in the order they are laid out in.
    pub const ALL: [Shape; 10] = [
        Shape::One,
        Shape::OneKept,
        Shape::Two,
        Shape::TwoKept,
        Shape::Three,
        Shape::ToGeneral,
        Shape::FromGeneral,
        Shape::Compare,
        Shape::CompareZero,
        Shape::ByAmount,
    ];

    /// The macro in `vector.h`, and the label its gadgets start at after `vector_`.
    pub fn name(self) -> &'static str {
        match self {
            Shape::One => "one",
            Shape::OneKept => "one_kept",
            Shape::Two => "two",
            Shape::TwoKept => "two_kept",
            Shape::Three => "three",
            Shape::ToGeneral => "to_general",
            Shape::FromGeneral => "from_general",
            Shape::Compare => "compare",
            Shape::CompareZero => "compare_zero",
            Shape::ByAmount => "by_amount",
        }
    }

    /// The bits of an instruction that are not registers.
    pub fn fixed(self) -> u32 {
        const D: u32 = 0x1f;
        const N: u32 = 0x1f << 5;
        const A: u32 = 0x1f << 10;
        const M: u32 = 0x1f << 16;
        match self {
            Shape::One | Shape::OneKept | Shape::ToGeneral | Shape::FromGeneral => !(D | N),
            Shape::Two | Shape::TwoKept | Shape::ByAmount => !(D | N | M),
            Shape::Three => !(D | N | A | M),
            // The one with zero has no use for the second register's bits, and the
            // CPU does not look at them.
            Shape::Compare | Shape::CompareZero => !(N | M),
        }
    }

    /// The registers a gadget of this shape runs its instruction on.
    pub fn registers(self) -> u32 {
        match self {
            Shape::One | Shape::OneKept => 1 << 5,
            Shape::Two | Shape::TwoKept | Shape::ByAmount | Shape::Compare => 1 << 5 | 2 << 16,
            Shape::Three => 1 << 5 | 2 << 16 | 3 << 10,
            Shape::ToGeneral => 10 | 1 << 5,
            Shape::FromGeneral => 10 << 5,
            Shape::CompareZero => 1 << 5,
        }
    }
}

/// One gadget.
pub struct Entry {
    pub shape: Shape,
    /// The instruction with its registers set aside.
    pub word: u32,
    /// The instruction on the gadget's registers, for the assembler.
    pub text: String,
}

// ---------------------------------------------------------------------------
// How the instructions are spelled
// ---------------------------------------------------------------------------

/// The arrangement `size:Q` names: `add v0.4s, ...` is size 2 and `Q` 1.
const T: [&str; 9] = ["8b", "16b", "4h", "8h", "2s", "4s", "1d", "2d", "1q"];
/// The scalar register of a size.
const V: [char; 4] = ['b', 'h', 's', 'd'];

fn t(size: u32, q: u32) -> &'static str {
    T[(size * 2 + q) as usize]
}
fn v(size: u32) -> char {
    V[size as usize]
}

/// The widths an operation is defined for, as `size` and `Q`.
#[derive(Clone, Copy, PartialEq)]
enum Widths {
    /// All but `.1d`, which is not a vector.
    All,
    /// No 64-bit element: the operation would need more than 64 bits a lane.
    NoD,
    /// `H` and `S`: the saturating doubling multiplies.
    HalfWord,
    ByteOrHalf,
    ByteOnly,
    /// The reductions, which need more than one pair.
    Across,
}

impl Widths {
    fn has(self, size: u32, q: u32) -> bool {
        match self {
            Widths::All => size != 3 || q != 0,
            Widths::NoD => size != 3,
            Widths::HalfWord => size == 1 || size == 2,
            Widths::ByteOrHalf => size < 2,
            Widths::ByteOnly => size == 0,
            Widths::Across => size < 2 || size == 2 && q != 0,
        }
    }
    fn each(self) -> impl Iterator<Item = (u32, u32)> {
        (0..4).flat_map(|size| [(size, 0), (size, 1)]).filter(move |&(size, q)| self.has(size, q))
    }
}

/// `size` and `Q` where they are in a vector instruction.
fn sized(word: u32, size: u32, q: u32) -> u32 {
    word | size << 22 | q << 30
}

/// The three widths a vector of floating-point numbers has, as the low bit of `size`
/// and `Q`: `2s`, `4s` and `2d`.
const FLOATS: [(u32, u32); 3] = [(0, 0), (0, 1), (1, 1)];

// ---------------------------------------------------------------------------
// The list
// ---------------------------------------------------------------------------

/// The gadgets, in the order they are in, which is all that names one.
pub fn table() -> Vec<Entry> {
    let mut all = Vec::with_capacity(4000);
    same_width(&mut all);
    other_widths(&mut all);
    one_register(&mut all);
    permutations(&mut all);
    scalars(&mut all);
    floating(&mut all);
    conversions(&mut all);
    by_an_immediate(&mut all);
    crypto(&mut all);
    all
}

type All = Vec<Entry>;

fn add(all: &mut All, shape: Shape, word: u32, text: String) {
    all.push(Entry { shape, word, text });
}

/// `0 Q U 01110 size 1 Rm opcode 1 Rn Rd`: every lane the same width.
fn same_width(all: &mut All) {
    use Shape::{Two, TwoKept};
    use Widths::{All as Any, ByteOnly, HalfWord, NoD};
    // By `U` and the opcode.
    let integer = [
        (0, 0x00, "shadd", NoD, Two),
        (1, 0x00, "uhadd", NoD, Two),
        (0, 0x01, "sqadd", Any, Two),
        (1, 0x01, "uqadd", Any, Two),
        (0, 0x02, "srhadd", NoD, Two),
        (1, 0x02, "urhadd", NoD, Two),
        (0, 0x04, "shsub", NoD, Two),
        (1, 0x04, "uhsub", NoD, Two),
        (0, 0x05, "sqsub", Any, Two),
        (1, 0x05, "uqsub", Any, Two),
        (0, 0x06, "cmgt", Any, Two),
        (1, 0x06, "cmhi", Any, Two),
        (0, 0x07, "cmge", Any, Two),
        (1, 0x07, "cmhs", Any, Two),
        (0, 0x08, "sshl", Any, Two),
        (1, 0x08, "ushl", Any, Two),
        (0, 0x09, "sqshl", Any, Two),
        (1, 0x09, "uqshl", Any, Two),
        (0, 0x0a, "srshl", Any, Two),
        (1, 0x0a, "urshl", Any, Two),
        (0, 0x0b, "sqrshl", Any, Two),
        (1, 0x0b, "uqrshl", Any, Two),
        (0, 0x0c, "smax", NoD, Two),
        (1, 0x0c, "umax", NoD, Two),
        (0, 0x0d, "smin", NoD, Two),
        (1, 0x0d, "umin", NoD, Two),
        (0, 0x0e, "sabd", NoD, Two),
        (1, 0x0e, "uabd", NoD, Two),
        (0, 0x0f, "saba", NoD, TwoKept),
        (1, 0x0f, "uaba", NoD, TwoKept),
        (0, 0x10, "add", Any, Two),
        (1, 0x10, "sub", Any, Two),
        (0, 0x11, "cmtst", Any, Two),
        (1, 0x11, "cmeq", Any, Two),
        (0, 0x12, "mla", NoD, TwoKept),
        (1, 0x12, "mls", NoD, TwoKept),
        (0, 0x13, "mul", NoD, Two),
        (1, 0x13, "pmul", ByteOnly, Two),
        (0, 0x14, "smaxp", NoD, Two),
        (1, 0x14, "umaxp", NoD, Two),
        (0, 0x15, "sminp", NoD, Two),
        (1, 0x15, "uminp", NoD, Two),
        (0, 0x16, "sqdmulh", HalfWord, Two),
        (1, 0x16, "sqrdmulh", HalfWord, Two),
        (0, 0x17, "addp", Any, Two),
    ];
    for (u, opcode, name, widths, shape) in integer {
        for (size, q) in widths.each() {
            let a = t(size, q);
            add(all, shape, sized(0x0e20_0400 | u << 29 | opcode << 11, size, q), format!("{name} v0.{a}, v1.{a}, v2.{a}"));
        }
    }
    // Opcode 3 is eight bitwise operations, which `U` and `size` pick.
    let logic = [("and", Two), ("bic", Two), ("orr", Two), ("orn", Two), ("eor", Two), ("bsl", TwoKept), ("bit", TwoKept), ("bif", TwoKept)];
    for (i, (name, shape)) in (0u32..).zip(logic) {
        for q in 0..2 {
            let a = t(0, q);
            add(all, shape, sized(0x0e20_1c00 | (i >> 2) << 29, i & 3, q), format!("{name} v0.{a}, v1.{a}, v2.{a}"));
        }
    }
    // Above `0x18` it is floating-point: the low bit of `size` is the precision and
    // the high one, after `U` here, another part of the opcode.
    let float = [
        (0, 0, 0x18, "fmaxnm", Two),
        (0, 1, 0x18, "fminnm", Two),
        (1, 0, 0x18, "fmaxnmp", Two),
        (1, 1, 0x18, "fminnmp", Two),
        (0, 0, 0x19, "fmla", TwoKept),
        (0, 1, 0x19, "fmls", TwoKept),
        (0, 0, 0x1a, "fadd", Two),
        (0, 1, 0x1a, "fsub", Two),
        (1, 0, 0x1a, "faddp", Two),
        (1, 1, 0x1a, "fabd", Two),
        (0, 0, 0x1b, "fmulx", Two),
        (1, 0, 0x1b, "fmul", Two),
        (0, 0, 0x1c, "fcmeq", Two),
        (1, 0, 0x1c, "fcmge", Two),
        (1, 1, 0x1c, "fcmgt", Two),
        (1, 0, 0x1d, "facge", Two),
        (1, 1, 0x1d, "facgt", Two),
        (0, 0, 0x1e, "fmax", Two),
        (0, 1, 0x1e, "fmin", Two),
        (1, 0, 0x1e, "fmaxp", Two),
        (1, 1, 0x1e, "fminp", Two),
        (0, 0, 0x1f, "frecps", Two),
        (0, 1, 0x1f, "frsqrts", Two),
        (1, 0, 0x1f, "fdiv", Two),
    ];
    for (u, a, opcode, name, shape) in float {
        for (sz, q) in FLOATS {
            let t = t(2 + sz, q);
            add(all, shape, sized(0x0e20_0400 | u << 29 | opcode << 11, a << 1 | sz, q), format!("{name} v0.{t}, v1.{t}, v2.{t}"));
        }
    }
}

/// `0 Q U 01110 size 1 Rm opcode 00 Rn Rd`: the result or an operand has lanes of
/// twice the width. `Q` is which half the narrow one is, and the second name.
fn other_widths(all: &mut All) {
    use Shape::{Two, TwoKept};
    /// Which operands are the wide ones.
    enum Wide {
        Result,
        ResultAndFirst,
        Operands,
    }
    use Wide::{Operands, Result, ResultAndFirst};
    let ops = [
        (0, 0x0, "saddl", Result, Two),
        (1, 0x0, "uaddl", Result, Two),
        (0, 0x1, "saddw", ResultAndFirst, Two),
        (1, 0x1, "uaddw", ResultAndFirst, Two),
        (0, 0x2, "ssubl", Result, Two),
        (1, 0x2, "usubl", Result, Two),
        (0, 0x3, "ssubw", ResultAndFirst, Two),
        (1, 0x3, "usubw", ResultAndFirst, Two),
        (0, 0x4, "addhn", Operands, Two),
        (1, 0x4, "raddhn", Operands, Two),
        (0, 0x5, "sabal", Result, TwoKept),
        (1, 0x5, "uabal", Result, TwoKept),
        (0, 0x6, "subhn", Operands, Two),
        (1, 0x6, "rsubhn", Operands, Two),
        (0, 0x7, "sabdl", Result, Two),
        (1, 0x7, "uabdl", Result, Two),
        (0, 0x8, "smlal", Result, TwoKept),
        (1, 0x8, "umlal", Result, TwoKept),
        (0, 0x9, "sqdmlal", Result, TwoKept),
        (0, 0xa, "smlsl", Result, TwoKept),
        (1, 0xa, "umlsl", Result, TwoKept),
        (0, 0xb, "sqdmlsl", Result, TwoKept),
        (0, 0xc, "smull", Result, Two),
        (1, 0xc, "umull", Result, Two),
        (0, 0xd, "sqdmull", Result, Two),
    ];
    for (u, opcode, name, wide, shape) in ops {
        // The saturating ones have no bytes.
        let from = if name.starts_with("sqd") { 1 } else { 0 };
        for (size, q) in (from..3).flat_map(|size| [(size, 0), (size, 1)]) {
            let (n, w, two) = (t(size, q), t(size + 1, 1), if q != 0 { "2" } else { "" });
            let (d, a, b) = match wide {
                Result => (w, n, n),
                ResultAndFirst => (w, w, n),
                Operands => (n, w, w),
            };
            // A narrow result in the upper half leaves the lower one.
            let shape = if matches!(wide, Operands) && q != 0 { TwoKept } else { shape };
            add(all, shape, sized(0x0e20_0000 | u << 29 | opcode << 12, size, q), format!("{name}{two} v0.{d}, v1.{a}, v2.{b}"));
        }
    }
    // The product of polynomials: bytes, and doublewords.
    for (size, w) in [(0, "8h"), (3, "1q")] {
        for (q, two) in [(0, ""), (1, "2")] {
            let n = t(size, q);
            add(all, Two, sized(0x0e20_e000, size, q), format!("pmull{two} v0.{w}, v1.{n}, v2.{n}"));
        }
    }
}

/// `0 Q U 01110 size 10000 opcode 10 Rn Rd`, and the reductions beside it.
fn one_register(all: &mut All) {
    use Shape::{One, OneKept};
    use Widths::{Across, All as Any, ByteOnly, ByteOrHalf, NoD};
    let same = [
        (0x0e20_0800, "rev64", NoD, One, ""),
        (0x2e20_0800, "rev32", ByteOrHalf, One, ""),
        (0x0e20_1800, "rev16", ByteOnly, One, ""),
        (0x0e20_4800, "cls", NoD, One, ""),
        (0x2e20_4800, "clz", NoD, One, ""),
        (0x0e20_5800, "cnt", ByteOnly, One, ""),
        (0x2e20_5800, "not", ByteOnly, One, ""),
        (0x0e20_3800, "suqadd", Any, OneKept, ""),
        (0x2e20_3800, "usqadd", Any, OneKept, ""),
        (0x0e20_7800, "sqabs", Any, One, ""),
        (0x2e20_7800, "sqneg", Any, One, ""),
        (0x0e20_8800, "cmgt", Any, One, ", #0"),
        (0x2e20_8800, "cmge", Any, One, ", #0"),
        (0x0e20_9800, "cmeq", Any, One, ", #0"),
        (0x2e20_9800, "cmle", Any, One, ", #0"),
        (0x0e20_a800, "cmlt", Any, One, ", #0"),
        (0x0e20_b800, "abs", Any, One, ""),
        (0x2e20_b800, "neg", Any, One, ""),
    ];
    for (word, name, widths, shape, zero) in same {
        for (size, q) in widths.each() {
            let a = t(size, q);
            add(all, shape, sized(word, size, q), format!("{name} v0.{a}, v1.{a}{zero}"));
        }
    }
    // `RBIT` is of bytes and has a one where a size would be.
    for q in 0..2 {
        add(all, One, sized(0x2e60_5800, 0, q), format!("rbit v0.{0}, v1.{0}", t(0, q)));
    }
    // Pairs of lanes added into one of twice the width.
    let pairs = [
        (0x0e20_2800, "saddlp", One),
        (0x2e20_2800, "uaddlp", One),
        (0x0e20_6800, "sadalp", OneKept),
        (0x2e20_6800, "uadalp", OneKept),
    ];
    for (word, name, shape) in pairs {
        for (size, q) in NoD.each() {
            add(all, shape, sized(word, size, q), format!("{name} v0.{}, v1.{}", t(size + 1, q), t(size, q)));
        }
    }
    // Narrowing, into the lower half with nothing in the upper one, or into that.
    for (word, name) in [(0x0e21_2800, "xtn"), (0x2e21_2800, "sqxtun"), (0x0e21_4800, "sqxtn"), (0x2e21_4800, "uqxtn")] {
        for (size, q) in NoD.each() {
            let (shape, two) = if q != 0 { (OneKept, "2") } else { (One, "") };
            add(all, shape, sized(word, size, q), format!("{name}{two} v0.{}, v1.{}", t(size, q), t(size + 1, 1)));
        }
    }
    for (size, q) in NoD.each() {
        let two = if q != 0 { "2" } else { "" };
        add(all, One, sized(0x2e21_3800, size, q), format!("shll{two} v0.{}, v1.{}, #{}", t(size + 1, 1), t(size, q), 8 << size));
    }
    // Across the lanes: into a scalar of their width, or of twice that.
    let across = [
        (0x0e31_b800, "addv", 0),
        (0x0e30_a800, "smaxv", 0),
        (0x2e30_a800, "umaxv", 0),
        (0x0e31_a800, "sminv", 0),
        (0x2e31_a800, "uminv", 0),
        (0x0e30_3800, "saddlv", 1),
        (0x2e30_3800, "uaddlv", 1),
    ];
    for (word, name, wider) in across {
        for (size, q) in Across.each() {
            add(all, One, sized(word, size, q), format!("{name} {}0, v1.{}", v(size + wider), t(size, q)));
        }
    }
    for (word, name) in [(0x6e30_f800, "fmaxv"), (0x6eb0_f800, "fminv"), (0x6e30_c800, "fmaxnmv"), (0x6eb0_c800, "fminnmv")] {
        add(all, One, word, format!("{name} s0, v1.4s"));
    }
    // Estimates of words.
    for (word, name) in [(0x0ea1_c800, "urecpe"), (0x2ea1_c800, "ursqrte")] {
        for q in 0..2 {
            add(all, One, sized(word, 0, q), format!("{name} v0.{0}, v1.{0}", t(2, q)));
        }
    }
    let float = [
        (0x0e21_d800, "scvtf", ""),
        (0x2e21_d800, "ucvtf", ""),
        (0x0ea1_b800, "fcvtzs", ""),
        (0x2ea1_b800, "fcvtzu", ""),
        (0x0e21_a800, "fcvtns", ""),
        (0x2e21_a800, "fcvtnu", ""),
        (0x0e21_b800, "fcvtms", ""),
        (0x2e21_b800, "fcvtmu", ""),
        (0x0ea1_a800, "fcvtps", ""),
        (0x2ea1_a800, "fcvtpu", ""),
        (0x0e21_c800, "fcvtas", ""),
        (0x2e21_c800, "fcvtau", ""),
        (0x0e21_8800, "frintn", ""),
        (0x2e21_8800, "frinta", ""),
        (0x0ea1_8800, "frintp", ""),
        (0x0e21_9800, "frintm", ""),
        (0x2e21_9800, "frintx", ""),
        (0x0ea1_9800, "frintz", ""),
        (0x2ea1_9800, "frinti", ""),
        (0x0ea0_f800, "fabs", ""),
        (0x2ea0_f800, "fneg", ""),
        (0x2ea1_f800, "fsqrt", ""),
        (0x0ea1_d800, "frecpe", ""),
        (0x2ea1_d800, "frsqrte", ""),
        (0x0ea0_d800, "fcmeq", ", #0.0"),
        (0x2ea0_c800, "fcmge", ", #0.0"),
        (0x0ea0_c800, "fcmgt", ", #0.0"),
        (0x2ea0_d800, "fcmle", ", #0.0"),
        (0x0ea0_e800, "fcmlt", ", #0.0"),
    ];
    for (word, name, zero) in float {
        for (sz, q) in FLOATS {
            add(all, One, sized(word, sz, q), format!("{name} v0.{0}, v1.{0}{zero}", t(2 + sz, q)));
        }
    }
    // To another precision: half and single, or single and double.
    for sz in 0..2 {
        for (q, two) in [(0, ""), (1, "2")] {
            let (n, w) = (t(1 + sz, q), t(2 + sz, 1));
            let narrow = if q != 0 { OneKept } else { One };
            add(all, narrow, sized(0x0e21_6800, sz, q), format!("fcvtn{two} v0.{n}, v1.{w}"));
            add(all, One, sized(0x0e21_7800, sz, q), format!("fcvtl{two} v0.{w}, v1.{n}"));
            if sz == 1 {
                add(all, narrow, sized(0x2e21_6800, sz, q), format!("fcvtxn{two} v0.{n}, v1.{w}"));
            }
        }
    }
}

/// Lanes and bytes taken from two registers.
fn permutations(all: &mut All) {
    for (op, name) in [(1, "uzp1"), (2, "trn1"), (3, "zip1"), (5, "uzp2"), (6, "trn2"), (7, "zip2")] {
        for (size, q) in Widths::All.each() {
            add(all, Shape::Two, sized(0x0e00_0800 | op << 12, size, q), format!("{name} v0.{0}, v1.{0}, v2.{0}", t(size, q)));
        }
    }
    for (q, bytes) in [(0, 8), (1, 16)] {
        for i in 0..bytes {
            add(all, Shape::Two, sized(0x2e00_0000 | i << 11, 0, q), format!("ext v0.{0}, v1.{0}, v2.{0}, #{i}", t(0, q)));
        }
    }
    // A table of one register. A longer one is a gadget of its own.
    for q in 0..2 {
        let a = t(0, q);
        add(all, Shape::Two, sized(0x0e00_0000, 0, q), format!("tbl v0.{a}, {{v1.16b}}, v2.{a}"));
        add(all, Shape::TwoKept, sized(0x0e00_1000, 0, q), format!("tbx v0.{a}, {{v1.16b}}, v2.{a}"));
    }
}

/// `01 U 11110 ...`: the vector instructions on one lane.
fn scalars(all: &mut All) {
    use Shape::{One, OneKept, Two, TwoKept};
    let sizes = |widths: Widths| (0..4u32).filter(move |&size| widths.has(size, 1));
    let same = [
        (0, 0x01, "sqadd"),
        (1, 0x01, "uqadd"),
        (0, 0x05, "sqsub"),
        (1, 0x05, "uqsub"),
        (0, 0x09, "sqshl"),
        (1, 0x09, "uqshl"),
        (0, 0x0b, "sqrshl"),
        (1, 0x0b, "uqrshl"),
    ];
    let three = |all: &mut All, u: u32, opcode: u32, size: u32, name: &str| {
        let r = v(size);
        add(all, Two, 0x5e20_0400 | u << 29 | size << 22 | opcode << 11, format!("{name} {r}0, {r}1, {r}2"));
    };
    for (u, opcode, name) in same {
        for size in sizes(Widths::All) {
            three(all, u, opcode, size, name);
        }
    }
    for (u, name) in [(0, "sqdmulh"), (1, "sqrdmulh")] {
        for size in sizes(Widths::HalfWord) {
            three(all, u, 0x16, size, name);
        }
    }
    // The rest have only a doubleword.
    let doubles = [
        (0, 0x06, "cmgt"),
        (1, 0x06, "cmhi"),
        (0, 0x07, "cmge"),
        (1, 0x07, "cmhs"),
        (0, 0x08, "sshl"),
        (1, 0x08, "ushl"),
        (0, 0x0a, "srshl"),
        (1, 0x0a, "urshl"),
        (0, 0x10, "add"),
        (1, 0x10, "sub"),
        (0, 0x11, "cmtst"),
        (1, 0x11, "cmeq"),
    ];
    for (u, opcode, name) in doubles {
        three(all, u, opcode, 3, name);
    }
    let float = [
        (1, 1, 0x1a, "fabd"),
        (0, 0, 0x1b, "fmulx"),
        (0, 0, 0x1c, "fcmeq"),
        (1, 0, 0x1c, "fcmge"),
        (1, 1, 0x1c, "fcmgt"),
        (1, 0, 0x1d, "facge"),
        (1, 1, 0x1d, "facgt"),
        (0, 0, 0x1f, "frecps"),
        (0, 1, 0x1f, "frsqrts"),
    ];
    for (u, a, opcode, name) in float {
        for sz in 0..2 {
            let r = v(2 + sz);
            add(all, Two, 0x5e20_0400 | u << 29 | a << 23 | sz << 22 | opcode << 11, format!("{name} {r}0, {r}1, {r}2"));
        }
    }
    // The long ones: words of halfwords, doublewords of words.
    for (opcode, name, shape) in [(0x9, "sqdmlal", TwoKept), (0xb, "sqdmlsl", TwoKept), (0xd, "sqdmull", Two)] {
        for size in sizes(Widths::HalfWord) {
            let (n, w) = (v(size), v(size + 1));
            add(all, shape, 0x5e20_0000 | size << 22 | opcode << 12, format!("{name} {w}0, {n}1, {n}2"));
        }
    }
    // By an element, which for these has no other scalar form. Any element is copied
    // out first, so it is always the first one.
    for (word, name) in [(0x5f80_1000, "fmla"), (0x5f80_5000, "fmls")] {
        for sz in 0..2 {
            let r = v(2 + sz);
            add(all, TwoKept, word | sz << 22, format!("{name} {r}0, {r}1, v2.{r}[0]"));
        }
    }

    let one = |all: &mut All, shape: Shape, word: u32, size: u32, name: &str, zero: &str| {
        let r = v(size);
        add(all, shape, word | size << 22, format!("{name} {r}0, {r}1{zero}"));
    };
    for (word, name, shape) in [
        (0x5e20_3800, "suqadd", OneKept),
        (0x7e20_3800, "usqadd", OneKept),
        (0x5e20_7800, "sqabs", One),
        (0x7e20_7800, "sqneg", One),
    ] {
        for size in sizes(Widths::All) {
            one(all, shape, word, size, name, "");
        }
    }
    for (word, name, zero) in [
        (0x5e20_8800, "cmgt", ", #0"),
        (0x7e20_8800, "cmge", ", #0"),
        (0x5e20_9800, "cmeq", ", #0"),
        (0x7e20_9800, "cmle", ", #0"),
        (0x5e20_a800, "cmlt", ", #0"),
        (0x5e20_b800, "abs", ""),
        (0x7e20_b800, "neg", ""),
    ] {
        one(all, One, word, 3, name, zero);
    }
    for (word, name) in [(0x7e21_2800, "sqxtun"), (0x5e21_4800, "sqxtn"), (0x7e21_4800, "uqxtn")] {
        for size in 0..3 {
            add(all, One, word | size << 22, format!("{name} {}0, {}1", v(size), v(size + 1)));
        }
    }
    add(all, One, 0x7e61_6800, "fcvtxn s0, d1".into());
    let float = [
        (0x5e21_a800, "fcvtns", ""),
        (0x7e21_a800, "fcvtnu", ""),
        (0x5ea1_a800, "fcvtps", ""),
        (0x7ea1_a800, "fcvtpu", ""),
        (0x5e21_b800, "fcvtms", ""),
        (0x7e21_b800, "fcvtmu", ""),
        (0x5ea1_b800, "fcvtzs", ""),
        (0x7ea1_b800, "fcvtzu", ""),
        (0x5e21_c800, "fcvtas", ""),
        (0x7e21_c800, "fcvtau", ""),
        (0x5e21_d800, "scvtf", ""),
        (0x7e21_d800, "ucvtf", ""),
        (0x5ea1_d800, "frecpe", ""),
        (0x7ea1_d800, "frsqrte", ""),
        (0x5ea1_f800, "frecpx", ""),
        (0x5ea0_c800, "fcmgt", ", #0.0"),
        (0x7ea0_c800, "fcmge", ", #0.0"),
        (0x5ea0_d800, "fcmeq", ", #0.0"),
        (0x7ea0_d800, "fcmle", ", #0.0"),
        (0x5ea0_e800, "fcmlt", ", #0.0"),
    ];
    for (word, name, zero) in float {
        for sz in 0..2 {
            let r = v(2 + sz);
            add(all, One, word | sz << 22, format!("{name} {r}0, {r}1{zero}"));
        }
    }
    // A pair of lanes into one.
    add(all, One, 0x5ef1_b800, "addp d0, v1.2d".into());
    for (word, name) in [
        (0x7e30_d800, "faddp"),
        (0x7e30_f800, "fmaxp"),
        (0x7eb0_f800, "fminp"),
        (0x7e30_c800, "fmaxnmp"),
        (0x7eb0_c800, "fminnmp"),
    ] {
        for (sz, pair) in [(0, "2s"), (1, "2d")] {
            add(all, One, word | sz << 22, format!("{name} {}0, v1.{pair}", v(2 + sz)));
        }
    }
}

/// `0 00 11110 ftype 1 ...`: arithmetic on one number.
fn floating(all: &mut All) {
    use Shape::{Compare, CompareZero, One, Three, Two};
    for ftype in 0..2 {
        let (r, at) = (v(2 + ftype), ftype << 22);
        for (opcode, name) in [
            (0, "fmov"),
            (1, "fabs"),
            (2, "fneg"),
            (3, "fsqrt"),
            (8, "frintn"),
            (9, "frintp"),
            (10, "frintm"),
            (11, "frintz"),
            (12, "frinta"),
            (14, "frintx"),
            (15, "frinti"),
        ] {
            add(all, One, 0x1e20_4000 | at | opcode << 15, format!("{name} {r}0, {r}1"));
        }
        for (opcode, name) in
            (0u32..).zip(["fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul"])
        {
            add(all, Two, 0x1e20_0800 | at | opcode << 12, format!("{name} {r}0, {r}1, {r}2"));
        }
        for (op, name) in [(0, "fmadd"), (0x8000, "fmsub"), (0x20_0000, "fnmadd"), (0x20_8000, "fnmsub")] {
            add(all, Three, 0x1f00_0000 | at | op, format!("{name} {r}0, {r}1, {r}2, {r}3"));
        }
        for (e, name) in [(0, "fcmp"), (0x10, "fcmpe")] {
            add(all, Compare, 0x1e20_2000 | at | e, format!("{name} {r}1, {r}2"));
            add(all, CompareZero, 0x1e20_2008 | at | e, format!("{name} {r}1, #0.0"));
        }
    }
    // Between the precisions, as `ftype` has the source and the opcode the result.
    for (from, to) in [(0, 1), (0, 3), (1, 0), (1, 3), (3, 0), (3, 1)] {
        let r = |ftype: u32| if ftype == 3 { 'h' } else { v(2 + ftype) };
        add(all, One, 0x1e22_4000 | from << 22 | to << 15, format!("fcvt {}0, {}1", r(to), r(from)));
    }
}

/// Between a number and an integer in a general register.
fn conversions(all: &mut All) {
    use Shape::{FromGeneral, ToGeneral};
    for sf in 0..2u32 {
        let x = if sf != 0 { 'x' } else { 'w' };
        for ftype in 0..2 {
            let (r, at) = (v(2 + ftype), sf << 31 | ftype << 22);
            // By the rounding and the opcode.
            for (rmode, opcode, name) in [
                (0, 0, "fcvtns"),
                (0, 1, "fcvtnu"),
                (0, 4, "fcvtas"),
                (0, 5, "fcvtau"),
                (1, 0, "fcvtps"),
                (1, 1, "fcvtpu"),
                (2, 0, "fcvtms"),
                (2, 1, "fcvtmu"),
                (3, 0, "fcvtzs"),
                (3, 1, "fcvtzu"),
            ] {
                add(all, ToGeneral, 0x1e20_0000 | at | rmode << 19 | opcode << 16, format!("{name} {x}10, {r}1"));
            }
            for (opcode, name) in [(2, "scvtf"), (3, "ucvtf")] {
                add(all, FromGeneral, 0x1e20_0000 | at | opcode << 16, format!("{name} {r}0, {x}10"));
            }
            // In fixed point, by how many bits are the fraction.
            for bits in 1..=if sf != 0 { 64 } else { 32 } {
                let at = at | (64 - bits) << 10;
                for (opcode, name) in [(0x18, "fcvtzs"), (0x19, "fcvtzu")] {
                    add(all, ToGeneral, 0x1e00_0000 | at | opcode << 16, format!("{name} {x}10, {r}1, #{bits}"));
                }
                for (opcode, name) in [(2, "scvtf"), (3, "ucvtf")] {
                    add(all, FromGeneral, 0x1e00_0000 | at | opcode << 16, format!("{name} {r}0, {x}10, #{bits}"));
                }
            }
        }
    }
}

/// `0 Q U 011110 immh:immb opcode 1 Rn Rd`, and the scalar ones. Most of the shifts
/// are the shift by a register of that amount in every byte, a negative one for a
/// right shift, and `gen` makes them of these. Here is what has no such form.
fn by_an_immediate(all: &mut All) {
    use Shape::{ByAmount, One, OneKept};
    for (word, name) in [
        (0x0e20_4400, "sshl"),
        (0x2e20_4400, "ushl"),
        (0x0e20_4c00, "sqshl"),
        (0x2e20_4c00, "uqshl"),
        (0x0e20_5400, "srshl"),
        (0x2e20_5400, "urshl"),
    ] {
        for (size, q) in Widths::All.each() {
            add(all, ByAmount, sized(word, size, q), format!("{name} v0.{0}, v1.{0}, v2.{0}", t(size, q)));
        }
        // The scalar ones, which are of doublewords but for the saturating.
        let sizes = if name.contains('q') { 0..4 } else { 3..4 };
        for size in sizes {
            let r = v(size);
            add(all, ByAmount, word & 0x2fff_ffff | 0x5000_0000 | size << 22, format!("{name} {r}0, {r}1, {r}2"));
        }
    }
    // `SHRN`: the ones a search for a byte ends in. The others that narrow are a
    // shift and a narrowing.
    for size in 0..3 {
        let bits = 8 << size;
        for (q, two, shape) in [(0, "", One), (1, "2", OneKept)] {
            for by in 1..=bits {
                let word = 0x0f00_8400 | q << 30 | (2 * bits - by) << 16;
                add(all, shape, word, format!("shrn{two} v0.{}, v1.{}, #{by}", t(size, q), t(size + 1, 1)));
            }
        }
    }
    // Lengthening, by nothing: `SXTL` and `UXTL`.
    for (u, name) in [(0, "sshll"), (1, "ushll")] {
        for (size, q) in Widths::NoD.each() {
            let two = if q != 0 { "2" } else { "" };
            let word = 0x0f00_a400 | u << 29 | q << 30 | (8 << size) << 16;
            add(all, One, word, format!("{name}{two} v0.{}, v1.{}, #0", t(size + 1, 1), t(size, q)));
        }
    }
    // Signed in and unsigned out.
    for size in 0..4 {
        let bits = 8 << size;
        for by in 0..bits {
            for q in 0..2 {
                if Widths::All.has(size, q) {
                    let word = 0x2f00_6400 | q << 30 | (bits + by) << 16;
                    add(all, One, word, format!("sqshlu v0.{0}, v1.{0}, #{by}", t(size, q)));
                }
            }
            let r = v(size);
            add(all, One, 0x7f00_6400 | (bits + by) << 16, format!("sqshlu {r}0, {r}1, #{by}"));
        }
    }
    // Fixed point, by how many bits are the fraction.
    for (word, name) in [(0x0f00_e400, "scvtf"), (0x2f00_e400, "ucvtf"), (0x0f00_fc00, "fcvtzs"), (0x2f00_fc00, "fcvtzu")] {
        for size in 2..4 {
            let bits = 8 << size;
            for fraction in 1..=bits {
                let at = (2 * bits - fraction) << 16;
                for q in 0..2 {
                    if Widths::All.has(size, q) {
                        add(all, One, word | q << 30 | at, format!("{name} v0.{0}, v1.{0}, #{fraction}", t(size, q)));
                    }
                }
                let r = v(size);
                add(all, One, word | 0x5000_0000 | at, format!("{name} {r}0, {r}1, #{fraction}"));
            }
        }
    }
}

/// AES, SHA-1 and SHA-256, which the oldest host has. SHA-512 and the rest are
/// `crates/asbestos/crypto`'s.
fn crypto(all: &mut All) {
    use Shape::{One, OneKept, TwoKept};
    for (word, text, shape) in [
        (0x4e28_4800, "aese v0.16b, v1.16b", OneKept),
        (0x4e28_5800, "aesd v0.16b, v1.16b", OneKept),
        (0x4e28_6800, "aesmc v0.16b, v1.16b", One),
        (0x4e28_7800, "aesimc v0.16b, v1.16b", One),
        (0x5e28_0800, "sha1h s0, s1", One),
        (0x5e28_1800, "sha1su1 v0.4s, v1.4s", OneKept),
        (0x5e28_2800, "sha256su0 v0.4s, v1.4s", OneKept),
        (0x5e00_0000, "sha1c q0, s1, v2.4s", TwoKept),
        (0x5e00_1000, "sha1p q0, s1, v2.4s", TwoKept),
        (0x5e00_2000, "sha1m q0, s1, v2.4s", TwoKept),
        (0x5e00_3000, "sha1su0 v0.4s, v1.4s, v2.4s", TwoKept),
        (0x5e00_4000, "sha256h q0, q1, v2.4s", TwoKept),
        (0x5e00_5000, "sha256h2 q0, q1, v2.4s", TwoKept),
        (0x5e00_6000, "sha256su1 v0.4s, v1.4s, v2.4s", TwoKept),
    ] {
        add(all, shape, word, text.into());
    }
}

// ---------------------------------------------------------------------------
// The generated file
// ---------------------------------------------------------------------------

/// `vector.S`: the gadgets of each shape one after another, all of one size, from
/// `vector_<shape>` to `vector_<shape>_end`.
pub fn assembly() -> String {
    use std::fmt::Write;
    let all = table();
    let mut out = String::from("// Written by crates/asbestos/gadgets from crates/asbestos/vector.\n#include \"vector.h\"\n.text\n");
    for shape in Shape::ALL {
        let name = shape.name();
        let _ = writeln!(out, "gadgets_from vector_{name}");
        for e in all.iter().filter(|e| e.shape == shape) {
            let _ = writeln!(out, "{name} {}", e.text);
        }
        let _ = writeln!(out, "gadgets_to vector_{name}");
    }
    out
}

// ---------------------------------------------------------------------------
// The lookup
// ---------------------------------------------------------------------------

/// Which gadget: the `index`th of those of its shape.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Found {
    pub shape: Shape,
    pub index: u16,
}

/// The table, to be asked. Sorted by word, for each set of bits that are not
/// registers.
pub struct Index {
    by_fixed: Vec<(u32, Vec<(u32, Found)>)>,
    by_amount: Vec<(u32, u16)>,
}

impl Index {
    pub fn new() -> Index {
        let mut index = Index { by_fixed: Vec::new(), by_amount: Vec::new() };
        let mut counts = [0u16; Shape::ALL.len()];
        for e in table() {
            let count = &mut counts[e.shape as usize];
            let found = Found { shape: e.shape, index: *count };
            *count += 1;
            if e.shape == Shape::ByAmount {
                index.by_amount.push((e.word, found.index));
                continue;
            }
            let fixed = e.shape.fixed();
            let at = index.by_fixed.iter().position(|(f, _)| *f == fixed).unwrap_or_else(|| {
                index.by_fixed.push((fixed, Vec::new()));
                index.by_fixed.len() - 1
            });
            index.by_fixed[at].1.push((e.word, found));
        }
        for (_, words) in &mut index.by_fixed {
            words.sort_unstable_by_key(|w| w.0);
        }
        index.by_amount.sort_unstable();
        index
    }

    /// The gadget that is `insn`, whatever its registers.
    pub fn find(&self, insn: u32) -> Option<Found> {
        self.by_fixed.iter().find_map(|(fixed, words)| {
            let at = words.binary_search_by_key(&(insn & fixed), |w| w.0).ok()?;
            Some(words[at].1)
        })
    }

    /// The gadget that is the register shift `word`, by an immediate.
    pub fn by_amount(&self, word: u32) -> Option<Found> {
        let at = self.by_amount.binary_search_by_key(&word, |w| w.0).ok()?;
        Some(Found { shape: Shape::ByAmount, index: self.by_amount[at].1 })
    }

    /// How many gadgets there are of a shape.
    pub fn count(&self, shape: Shape) -> usize {
        if shape == Shape::ByAmount {
            return self.by_amount.len();
        }
        self.by_fixed.iter().flat_map(|(_, words)| words).filter(|(_, f)| f.shape == shape).count()
    }
}

impl Default for Index {
    fn default() -> Self {
        Index::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A register in a word would make it one register's instruction, and a word that
    /// is there twice is one gadget too many or, with another text, a mistake.
    #[test]
    fn a_word_has_no_registers_and_is_there_once() {
        let mut seen = std::collections::BTreeMap::new();
        for e in table() {
            assert_eq!(e.word & !e.shape.fixed(), 0, "{:#010x} {}", e.word, e.text);
            let key = (e.shape == Shape::ByAmount, e.word);
            if let Some(other) = seen.insert(key, e.text.clone()) {
                panic!("{:#010x} is {} and {other}", e.word, e.text);
            }
        }
        assert!(seen.len() > 2500, "{}", seen.len());
    }

    #[test]
    fn an_instruction_is_found_whatever_its_registers() {
        let index = Index::new();
        let text = |insn: u32| {
            let f = index.find(insn)?;
            table().into_iter().filter(|e| e.shape == f.shape).nth(f.index as usize).map(|e| e.text)
        };
        // add v31.4s, v30.4s, v29.4s; fmadd d3, d4, d5, d6; fcmp d7, d8; fcvtzs w9, s10
        assert_eq!(text(0x4ebd_87df).unwrap(), "add v0.4s, v1.4s, v2.4s");
        assert_eq!(text(0x1f45_1883).unwrap(), "fmadd d0, d1, d2, d3");
        assert_eq!(text(0x1e68_20e0).unwrap(), "fcmp d1, d2");
        assert_eq!(text(0x1e38_0149).unwrap(), "fcvtzs w10, s1");
        // Not instructions: add v0.1d; fcmp with its low bits set.
        assert_eq!(text(0x0ee0_8400), None);
        assert_eq!(text(0x1e68_20e1), None);
        let all = table();
        let mut expected = [0u16; Shape::ALL.len()];
        for e in &all {
            let idx = expected[e.shape as usize];
            expected[e.shape as usize] += 1;
            if e.shape == Shape::ByAmount {
                let f = index.by_amount(e.word).unwrap_or_else(|| panic!("{}", e.text));
                assert_eq!(f, Found { shape: Shape::ByAmount, index: idx }, "{}", e.text);
                continue;
            }
            let f = index.find(e.word | !e.shape.fixed()).unwrap_or_else(|| panic!("{}", e.text));
            assert_eq!(f, Found { shape: e.shape, index: idx }, "{}", e.text);
        }
        // No two non-ByAmount encodings may overlap across different masks.
        let fixed_entries: Vec<_> = all.iter().filter(|e| e.shape != Shape::ByAmount).collect();
        for (i, a) in fixed_entries.iter().enumerate() {
            let fa = a.shape.fixed();
            for b in &fixed_entries[i + 1..] {
                let common = fa & b.shape.fixed();
                assert_ne!((a.word ^ b.word) & common, 0, "overlapping encodings: {} and {}", a.text, b.text);
            }
        }
    }

    #[test]
    fn assembly_emits_only_plain_mnemonics_and_markers() {
        let asm = assembly();
        let shapes: Vec<&str> = Shape::ALL.iter().map(|s| s.name()).collect();
        for line in asm.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with("//") || s == "#include \"vector.h\"" || s == ".text" {
                continue;
            }
            assert!(!s.contains(';'), "multiple statements on one line: {s}");
            let mut parts = s.split_whitespace();
            let head = parts.next().unwrap();
            if matches!(head, "gadgets_from" | "gadgets_to") {
                let sym = parts.next().expect("missing region symbol");
                assert!(sym.starts_with("vector_") && parts.next().is_none(), "unexpected marker: {s}");
                continue;
            }
            assert!(shapes.contains(&head), "unexpected line in generated vector.S: {s}");
            let mnemonic = parts.next().expect("missing mnemonic");
            assert!(
                mnemonic.bytes().all(|b| b.is_ascii_alphanumeric()),
                "non-mnemonic token in generated vector.S: {s}"
            );
        }
    }
}
