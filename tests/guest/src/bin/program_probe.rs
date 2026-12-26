//! Random programs, a line for every fifty: what a real CPU makes of them, and what the
//! interpreter does.
//!
//! `insn_semantics` runs one instruction at a time. What it cannot see is what is
//! between instructions: two compiled into one gadget, a constant made of several, a
//! branch that is chained to the next block or is not yet, a return that finds its
//! call, a loop that goes round after its blocks were linked, a block that ends with
//! its page. So here are programs: some hundred instructions of arithmetic, loads and
//! stores of every form and width, comparisons and the branches over what follows
//! them, calls to leaves by `BL` and `BLR`, and `BR`, in a loop.
//!
//! Everything is at fixed addresses, so the registers are the same on both sides,
//! addresses in them included. The line is a digest of the registers, the flags and
//! the data after each program. To find the one that differs, name it:
//!
//!   program_probe <n>    program n alone: its words, and what it leaves
//!
//! No store-exclusive: one may fail for no reason of the program's, on a CPU.

use std::arch::global_asm;

const CODE: usize = 0x3_0000_0000;
const DATA: usize = 0x3_1000_0000;
const DATA_LEN: usize = 0x18000;
const STACK: usize = 0x3_2000_0000;
const PROGRAMS: u64 = 3000;

#[repr(C)]
#[derive(Clone, Copy)]
struct State {
    x: [u64; 31],
    sp: u64,
    nzcv: u64,
    v: [[u64; 2]; 32],
}

unsafe extern "C" {
    /// Load everything but x18, x29 and x30 from the state, call the code, and put it
    /// all back.
    fn program_run(state: *mut State, code: *const u32);
}

// x30 is the way back and has the code's address on the way in, and the first thing a
// program does is keep it. No signal may come: the stack pointer is whatever the
// program makes of it.
global_asm!(
    ".text", ".balign 4", ".global program_run", "program_run:",
    "stp x29, x30, [sp, #-176]!",
    "stp x19, x20, [sp, #16]", "stp x21, x22, [sp, #32]", "stp x23, x24, [sp, #48]",
    "stp x25, x26, [sp, #64]", "stp x27, x28, [sp, #80]",
    "stp d8, d9, [sp, #96]", "stp d10, d11, [sp, #112]",
    "stp d12, d13, [sp, #128]", "stp d14, d15, [sp, #144]",
    "str x0, [sp, #160]",
    "adrp x2, PROGRAM_SP", "mov x3, sp", "str x3, [x2, :lo12:PROGRAM_SP]",
    "mov x30, x1", "add x9, x0, #264",
    "ld1 {{v0.2d-v3.2d}}, [x9], #64", "ld1 {{v4.2d-v7.2d}}, [x9], #64",
    "ld1 {{v8.2d-v11.2d}}, [x9], #64", "ld1 {{v12.2d-v15.2d}}, [x9], #64",
    "ld1 {{v16.2d-v19.2d}}, [x9], #64", "ld1 {{v20.2d-v23.2d}}, [x9], #64",
    "ld1 {{v24.2d-v27.2d}}, [x9], #64", "ld1 {{v28.2d-v31.2d}}, [x9], #64",
    "ldp x8, x9, [x0, #248]", "mov sp, x8", "msr nzcv, x9",
    "ldp x2, x3, [x0, #16]", "ldp x4, x5, [x0, #32]", "ldp x6, x7, [x0, #48]",
    "ldp x8, x9, [x0, #64]", "ldp x10, x11, [x0, #80]", "ldp x12, x13, [x0, #96]",
    "ldp x14, x15, [x0, #112]", "ldp x16, x17, [x0, #128]", "ldp x19, x20, [x0, #152]",
    "ldp x21, x22, [x0, #168]", "ldp x23, x24, [x0, #184]", "ldp x25, x26, [x0, #200]",
    "ldp x27, x28, [x0, #216]", "ldp x0, x1, [x0]",
    "blr x30",
    "adrp x30, PROGRAM_SP", "ldr x30, [x30, :lo12:PROGRAM_SP]", "ldr x30, [x30, #160]",
    "stp x0, x1, [x30]", "mrs x1, nzcv", "mov x0, sp", "stp x0, x1, [x30, #248]",
    "stp x2, x3, [x30, #16]", "stp x4, x5, [x30, #32]", "stp x6, x7, [x30, #48]",
    "stp x8, x9, [x30, #64]", "stp x10, x11, [x30, #80]", "stp x12, x13, [x30, #96]",
    "stp x14, x15, [x30, #112]", "stp x16, x17, [x30, #128]", "stp x19, x20, [x30, #152]",
    "stp x21, x22, [x30, #168]", "stp x23, x24, [x30, #184]", "stp x25, x26, [x30, #200]",
    "stp x27, x28, [x30, #216]",
    "add x9, x30, #264",
    "st1 {{v0.2d-v3.2d}}, [x9], #64", "st1 {{v4.2d-v7.2d}}, [x9], #64",
    "st1 {{v8.2d-v11.2d}}, [x9], #64", "st1 {{v12.2d-v15.2d}}, [x9], #64",
    "st1 {{v16.2d-v19.2d}}, [x9], #64", "st1 {{v20.2d-v23.2d}}, [x9], #64",
    "st1 {{v24.2d-v27.2d}}, [x9], #64", "st1 {{v28.2d-v31.2d}}, [x9], #64",
    "adrp x9, PROGRAM_SP", "ldr x9, [x9, :lo12:PROGRAM_SP]", "mov sp, x9",
    "ldp d14, d15, [sp, #144]", "ldp d12, d13, [sp, #128]",
    "ldp d10, d11, [sp, #112]", "ldp d8, d9, [sp, #96]",
    "ldp x27, x28, [sp, #80]", "ldp x25, x26, [sp, #64]", "ldp x23, x24, [sp, #48]",
    "ldp x21, x22, [sp, #32]", "ldp x19, x20, [sp, #16]",
    "ldp x29, x30, [sp], #176", "ret",
    ".bss", ".balign 8", "PROGRAM_SP: .skip 8", ".text",
);

// ---------------------------------------------------------------------------
// What a program is made of
// ---------------------------------------------------------------------------

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u32) -> u32 {
        ((self.next() >> 32) % n as u64) as u32
    }
    fn one(&mut self) -> bool {
        self.next() >> 63 != 0
    }
    fn of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len() as u32) as usize]
    }
    /// A register a program may use for anything, x0 to x15, or now and then 31.
    fn any(&mut self) -> u32 {
        let n = self.below(18);
        if n >= 16 { 31 } else { n }
    }
    /// The same but never 31.
    fn general(&mut self) -> u32 {
        self.below(16)
    }
    fn value(&mut self) -> u64 {
        match self.below(8) {
            0 => 0,
            1 => u64::MAX,
            2 => self.below(300) as u64,
            3 => 1 << self.below(64),
            4 => self.next() as i32 as i64 as u64,
            5 => self.next() & 0xffff_ffff,
            6 => (1u64 << self.below(64)).wrapping_sub(1),
            _ => self.next(),
        }
    }
}

/// The data; a pointer that walks it, and is put back every time round; the count of
/// the loop; the way out; and an address for one instruction.
const BASE: u32 = 20;
const WALK: u32 = 19;
const COUNT: u32 = 21;
const OUT: u32 = 22;
const TEMP: u32 = 17;

/// `N:immr:imms` of a bitmask there is.
fn bitmask(r: &mut Random, sf: u32) -> u32 {
    loop {
        let (n, immr, imms) = (sf & r.below(2), r.below(64), r.below(64));
        let size = n << 6 | !imms & 0x3f;
        if size > 1 {
            let levels = (1 << size.ilog2()) - 1;
            if imms & levels != levels {
                return n << 22 | immr << 16 | imms << 10;
            }
        }
    }
}

/// An instruction that neither branches nor reaches memory.
fn arithmetic(r: &mut Random) -> u32 {
    let sf = r.below(2);
    let s = sf << 31;
    let bits = 32 << sf;
    let three = |r: &mut Random| r.any() << 16 | r.any() << 5 | r.any();
    match r.below(24) {
        // ADD, SUB, ADDS and SUBS: an immediate, a shifted register, an extended one.
        // Into 31 it is SP, without the flags.
        0..=3 => {
            let op = r.below(4);
            let rd = if op & 1 != 0 { r.any() } else if r.below(40) == 0 { 31 } else { r.general() };
            let imm = match r.below(3) {
                0 => r.below(32),
                1 => r.below(4096),
                _ => 1 << 12 | r.below(4096),
            };
            s | op << 29 | 0x1100_0000 | imm << 10 | r.any() << 5 | rd
        }
        4..=6 => {
            let amount = if r.one() { 0 } else { r.below(bits) };
            s | r.below(4) << 29 | 0x0b00_0000 | r.below(3) << 22 | amount << 10 | three(r)
        }
        // AND, ORR, EOR, ANDS and the inverted ones.
        7..=9 => {
            let amount = if r.one() { 0 } else { r.below(bits) };
            s | r.below(4) << 29 | 0x0a00_0000 | r.below(4) << 22 | r.below(2) << 21 | amount << 10 | three(r)
        }
        10 => {
            let op = r.below(4);
            let rd = if op & 1 != 0 { r.any() } else { r.general() };
            s | op << 29 | 0x0b20_0000 | r.any() << 16 | r.below(8) << 13 | r.below(5) << 10 | r.any() << 5 | rd
        }
        11 => {
            let op = r.below(4);
            let rd = if op == 3 { r.any() } else { r.general() };
            s | op << 29 | 0x1200_0000 | bitmask(r, sf) | r.any() << 5 | rd
        }
        // MOVN, MOVZ, MOVK.
        12 => s | r.of(&[0, 2, 3]) << 29 | 0x1280_0000 | r.below(2 << sf) << 21 | (r.value() as u32 & 0xffff) << 5 | r.any(),
        // SBFM, BFM, UBFM.
        13..=15 => {
            s | r.below(3) << 29 | 0x1300_0000 | sf << 22 | r.below(bits) << 16 | r.below(bits) << 10 | r.any() << 5 | r.any()
        }
        16 => s | 0x1380_0000 | sf << 22 | r.below(bits) << 10 | three(r), // EXTR
        17 => s | r.below(2) << 30 | 0x1a80_0000 | r.below(16) << 12 | r.below(2) << 10 | three(r), // CSEL
        18 => {
            // CCMP and CCMN, of a register or an immediate.
            let to = r.any() << 16 | r.below(16) << 12 | r.below(2) << 11 | r.any() << 5 | r.below(16);
            s | r.below(2) << 30 | 0x3a40_0000 | to
        }
        19 => s | 0x1ac0_0000 | r.of(&[2, 3, 8, 9, 10, 11]) << 10 | three(r), // UDIV to RORV
        20 => {
            let op = if sf == 1 { r.below(6) } else { r.of(&[0, 1, 2, 4, 5]) };
            s | 0x5ac0_0000 | op << 10 | r.any() << 5 | r.any() // RBIT to CLS
        }
        21 => {
            let op = r.of(&[s | 0x1b00_0000, s | 0x1b00_8000, 0x9b20_0000, 0x9b20_8000, 0x9ba0_0000, 0x9ba0_8000]);
            match r.below(4) {
                0 => r.of(&[0x9b40_7c00, 0x9bc0_7c00]) | three(r), // SMULH, UMULH
                1 => op | 31 << 10 | three(r),
                _ => op | r.any() << 10 | three(r),
            }
        }
        22 => s | r.below(4) << 29 | 0x1a00_0000 | three(r), // ADC, SBC
        _ => s | 0x2a00_03e0 | r.any() << 16 | r.any(),       // MOV
    }
}

/// A load or a store of the data, in any form there is.
fn memory(r: &mut Random, out: &mut Vec<u32>) {
    let vector = r.below(3) == 0;
    let (size, opc) = match (vector, r.below(4)) {
        (true, _) if r.below(3) == 0 => (0, 2 | r.below(2)), // a quadword
        (true, size) => (size, r.below(2)),
        (false, size) if r.one() => (size, 0),
        (false, 3) => (3, 1),
        (false, 2) => (2, 1 + r.below(2)),
        (false, size) => (size, 1 + r.below(3)),
    };
    let bytes = if vector && opc >= 2 { 16 } else { 1 << size };
    let rt = if vector { r.below(32) } else { r.any() };
    let v = (vector as u32) << 26;
    let access = size << 30 | v | opc << 22 | rt;
    let (base, walk) = (BASE << 5, WALK << 5);
    match r.below(12) {
        0 | 1 => out.push(access | 0x3900_0000 | r.below(4096.min(0x7000 / bytes)) << 10 | base),
        2 => out.push(access | 0x3800_0000 | r.below(512) << 12 | walk),
        3 | 4 => out.push(access | 0x3800_0400 | r.below(512) << 12 | r.below(2) << 11 | walk),
        5 | 6 => {
            // By a register, up to 2047 of them away, or back.
            out.push(0x9240_2800 | r.general() << 5 | TEMP); // and x17, xn, #0x7ff
            let back = r.below(4) == 0;
            if back {
                out.push(0xcb00_03e0 | TEMP << 16 | TEMP); // neg x17, x17
            }
            let extend = if back { r.of(&[3, 6, 7]) } else { r.of(&[2, 3, 6, 7]) };
            out.push(access | 0x3820_0800 | TEMP << 16 | extend << 13 | r.below(2) << 12 | base);
        }
        7 | 8 => {
            let load = r.below(2);
            let opc = if vector || load == 1 { r.below(3) } else { 2 * r.below(2) };
            // Into two different registers.
            let (a, b) = if vector {
                (rt, (rt + 1 + r.below(31)) % 32)
            } else if load == 1 {
                let a = r.general();
                (a, (a + 1 + r.below(15)) % 16)
            } else {
                (rt, r.any())
            };
            let mode = r.of(&[0x2900_0000, 0x2880_0000, 0x2980_0000]);
            out.push(opc << 30 | v | mode | load << 22 | r.below(128) << 15 | b << 10 | walk | a);
        }
        9 => {
            // Structures, a lane, and one element into all of them.
            let (q, load, rt) = (r.below(2), r.below(2) << 22, r.below(32));
            let post = if r.one() { 1 << 23 | 31 << 16 } else { 0 };
            if post != 0 {
                out.push(0xd100_c000 | walk | WALK); // sub x19, x19, #48
            }
            out.push(q << 30 | post | walk | rt | match r.below(3) {
                0 => {
                    let opcode = r.of(&[7, 10, 6, 2, 8, 4, 0]);
                    let size = r.below(if matches!(opcode, 8 | 4 | 0) && q == 0 { 3 } else { 4 });
                    0x0c00_0000 | load | opcode << 12 | size << 10
                }
                1 => {
                    let (opcode, s, size) =
                        [(0, r.below(2), r.below(4)), (2, r.below(2), 2 * r.below(2)), (4, r.below(2), 0), (4, 0, 1)][r.below(4) as usize];
                    0x0d00_0000 | load | r.below(2) << 21 | (opcode | r.below(2)) << 13 | s << 12 | size << 10
                }
                _ => 0x0d40_c000 | r.below(2) << 21 | r.below(2) << 13 | r.below(4) << 10,
            });
        }
        10 => {
            // LDAR, STLR, and the atomics, on an address that is aligned.
            out.push(0x9100_0000 | 8 * r.below(300) << 10 | base | TEMP); // add x17, x20, #
            let (size, at) = (r.below(4) << 30, TEMP << 5);
            out.push(size | at | r.any() | match r.below(3) {
                0 => 0x08df_fc00,
                1 => 0x089f_fc00,
                _ => 0x3820_0000 | r.below(4) << 22 | r.any() << 16 | r.below(9) << 12,
            });
        }
        _ => {
            // From the code, and over what is there.
            let opc = r.below(3);
            let words = if vector { 1 << opc } else { [1, 2, 1][opc as usize] };
            out.push(opc << 30 | v | 0x1800_0000 | 2 << 5 | rt);
            out.push(0x1400_0000 | (1 + words));
            out.extend((0..words).map(|_| r.next() as u32));
        }
    }
}

/// A branch over the next `n` instructions, taken or not.
fn branch(r: &mut Random, n: u32) -> u32 {
    let to = (n + 1) << 5;
    match r.below(5) {
        0 | 1 => 0x5400_0000 | to | r.below(16),
        2 => r.below(2) << 31 | 0x3400_0000 | r.below(2) << 24 | to | r.any(),
        3 => r.below(2) << 31 | 0x3600_0000 | r.below(2) << 24 | r.below(32) << 19 | to | r.any(),
        _ => 0x1400_0000 | (n + 1),
    }
}

/// What usually comes before one.
fn comparison(r: &mut Random, out: &mut Vec<u32>) {
    let sf = r.below(2);
    let (s, rn) = (sf << 31, r.any() << 5);
    let insn = match r.below(6) {
        0 => s | 0x7100_001f | r.below(4096) << 10 | rn,
        1 => s | 0x6b00_001f | r.any() << 16 | rn,
        2 => s | 0x7100_0000 | r.below(20) << 10 | rn | r.general(),
        3 => s | 0x6b00_0000 | r.any() << 16 | rn | r.general(),
        4 => {
            let masked = r.general();
            out.push(0x1200_0000 | bitmask(r, 0) | rn | masked);
            0x7100_001f | r.below(64) << 10 | masked << 5
        }
        _ => s | 0x7200_001f | bitmask(r, sf) | rn,
    };
    out.push(insn);
}

const LEAVES: u32 = 6;

fn program(r: &mut Random) -> Vec<u32> {
    let mut c = vec![0xaa1e_03e0 | OUT]; // mov x22, x30
    // Where a call goes in, and to which leaf; by its address if that is past them.
    let mut calls: Vec<(usize, u32)> = Vec::new();
    let top = c.len();
    c.push(0xaa00_03e0 | BASE << 16 | WALK); // mov x19, x20
    let len = 20 + r.below(120) as usize;
    while c.len() < len {
        match r.below(20) {
            0 => {
                // A constant in pieces.
                let (sf, rd) = (r.below(2), r.any());
                for i in 0..1 + r.below(4) {
                    let op = if i == 0 { 2 * r.below(2) } else { 3 };
                    let rd = if r.below(8) == 0 { r.any() } else { rd };
                    c.push(sf << 31 | op << 29 | 0x1280_0000 | r.below(2 << sf) << 21 | (r.value() as u32 & 0xffff) << 5 | rd);
                }
            }
            1..=10 => c.push(arithmetic(r)),
            11..=14 => memory(r, &mut c),
            15..=17 => {
                if r.below(4) != 0 {
                    comparison(r, &mut c);
                }
                let n = 1 + r.below(5);
                c.push(branch(r, n));
                c.extend((0..n).map(|_| arithmetic(r)));
            }
            18 => {
                calls.push((c.len(), r.below(LEAVES)));
                c.push(0);
            }
            _ if r.one() => {
                c.push(0x1000_0000 | 4 << 5 | TEMP); // adr x17, four from here
                c.push(0xd61f_0000 | TEMP << 5); // br x17
                c.extend([arithmetic(r), arithmetic(r)]);
            }
            _ => {
                calls.push((c.len(), LEAVES + r.below(LEAVES)));
                c.push(0);
                c.push(0xd63f_0000 | TEMP << 5); // blr x17
            }
        }
    }
    c.push(0xd100_0400 | COUNT << 5 | COUNT); // sub x21, x21, #1
    let back = (top as i32 - c.len() as i32) as u32 & 0x7ffff;
    c.push(0xb500_0000 | back << 5 | COUNT); // cbnz x21, the top
    c.push(0xaa00_03e0 | OUT << 16 | 30); // mov x30, x22
    c.push(0xd65f_03c0);
    let mut leaves = Vec::new();
    for _ in 0..LEAVES {
        leaves.push(c.len());
        for _ in 0..1 + r.below(4) {
            if r.below(4) == 0 { memory(r, &mut c) } else { c.push(arithmetic(r)) }
        }
        if r.below(3) == 0 {
            c.push(branch(r, 1));
            c.push(arithmetic(r));
        }
        c.push(0xd65f_03c0);
    }
    for (at, leaf) in calls {
        let words = leaves[(leaf % LEAVES) as usize] as u32 - at as u32;
        c[at] = if leaf < LEAVES { 0x9400_0000 | words } else { 0x1000_0000 | words << 5 | TEMP };
    }
    c
}

// ---------------------------------------------------------------------------
// Running one
// ---------------------------------------------------------------------------

/// Program `n`, its registers and its data.
fn prepare(n: u64) -> (usize, Vec<u32>, State, Vec<u64>) {
    let mut r = Random((n + 1).wrapping_mul(0xd1b5_4a32_d192_ed03) | 1);
    for _ in 0..4 {
        r.next();
    }
    // Anywhere in a page, so that some blocks end at the end of one.
    let start = r.below(1024) as usize;
    let words = program(&mut r);
    let mut state = State {
        x: std::array::from_fn(|_| r.value()),
        sp: STACK as u64 + 0x8000,
        nzcv: (r.below(16) as u64) << 28,
        v: std::array::from_fn(|_| [r.next(), r.next()]),
    };
    // A tag, now and then.
    let tag = if r.below(8) == 0 { r.next() << 56 } else { 0 };
    state.x[BASE as usize] = (DATA + 0x8000) as u64 | tag;
    state.x[COUNT as usize] = 1 + r.below(if n % 64 == 0 { 2000 } else { 12 }) as u64;
    for unused in [TEMP, OUT, WALK, 18, 29, 30] {
        state.x[unused as usize] = 0;
    }
    (start, words, state, (0..DATA_LEN / 8).map(|_| r.next()).collect())
}

/// Run program `n`, and answer what it leaves.
fn run(n: u64) -> (usize, Vec<u32>, State, u64) {
    let (start, words, mut state, data) = prepare(n);
    assert!(start + words.len() <= 0x3000 / 4, "program {n} overflows CODE mapping");
    // SAFETY: the mappings `main` made, which nothing else uses, and a program that
    // stays in them.
    unsafe {
        let ctr: u64;
        std::arch::asm!("mrs {0}, ctr_el0", out(reg) ctr);
        let dline = 4usize << ((ctr >> 16) & 0xf);
        let iline = 4usize << (ctr & 0xf);
        let at = (CODE as *mut u32).add(start);
        let start_addr = at as usize;
        let end_addr = at.add(words.len()) as usize;
        std::ptr::copy_nonoverlapping(words.as_ptr(), at, words.len());
        for line in (start_addr & !(dline - 1)..end_addr).step_by(dline) {
            std::arch::asm!("dc cvau, {0}", in(reg) line);
        }
        std::arch::asm!("dsb ish");
        for line in (start_addr & !(iline - 1)..end_addr).step_by(iline) {
            std::arch::asm!("ic ivau, {0}", in(reg) line);
        }
        std::arch::asm!("dsb ish", "isb");
        std::ptr::copy_nonoverlapping(data.as_ptr(), DATA as *mut u64, data.len());
        program_run(&mut state, at);
        // The way back into this program, which is not at a fixed address.
        state.x[OUT as usize] = 0;
        let after = std::slice::from_raw_parts(DATA as *const u64, data.len());
        (start, words, state, digest(after.iter().copied()))
    }
}

/// FNV-1a, a word at a time.
fn digest(words: impl IntoIterator<Item = u64>) -> u64 {
    words.into_iter().fold(0xcbf2_9ce4_8422_2325, |h, w| (h ^ w).wrapping_mul(0x100_0000_01b3).rotate_left(29))
}

fn registers(s: &State) -> impl Iterator<Item = u64> {
    s.x.iter().copied().chain([s.sp, s.nzcv]).chain(s.v.iter().flatten().copied())
}

fn main() {
    for (at, len, prot) in [
        (CODE, 0x3000, libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC),
        (DATA, DATA_LEN, libc::PROT_READ | libc::PROT_WRITE),
        (STACK, 0x10000, libc::PROT_READ | libc::PROT_WRITE),
    ] {
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE;
        // SAFETY: addresses nothing in a static program is at.
        let got = unsafe { libc::mmap(at as *mut _, len, prot, flags, -1, 0) };
        assert_eq!(got as usize, at, "a fixed mapping");
    }
    if let Some(n) = std::env::args().nth(1) {
        let (start, words, s, data) = run(n.parse().expect("the number of a program"));
        for (i, w) in words.iter().enumerate() {
            println!("{:#x}: {w:08x}", CODE + 4 * (start + i));
        }
        for (i, x) in s.x.iter().enumerate() {
            println!("x{i} {x:#x}");
        }
        println!("sp {:#x} nzcv {:#x} data {data:016x}", s.sp, s.nzcv);
        for (i, v) in s.v.iter().enumerate() {
            println!("v{i} {:016x}{:016x}", v[1], v[0]);
        }
        return;
    }
    println!("## random programs");
    for first in (0..PROGRAMS).step_by(50) {
        let all = digest((first..first + 50).flat_map(|n| {
            let (_, _, state, data) = run(n);
            registers(&state).chain([data]).collect::<Vec<_>>()
        }));
        println!("  programs {first} to {} -> {all:016x}", first + 49);
    }
}
