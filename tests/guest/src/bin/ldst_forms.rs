//! Every integer load and store form, against a model of it.
//!
//! The decoder folds each into one gadget and hands it places instead of
//! register numbers, so what can go wrong is a register read or written in the
//! wrong place -- number 31 is three different ones -- a sign, a scale, an extend,
//! a writeback, or the access that straddles two pages. An instruction is made up
//! from random fields, run once on random registers and a buffer, and everything
//! it could have touched is compared.
//!
//! Left out is what the architecture leaves out: a load that writes back to a
//! register it loads, a pair loaded into one register, and a stack pointer that is
//! not aligned to sixteen.

use guest_tests::{Harness, check};
use std::arch::global_asm;

const PAGE: usize = 4096;
/// Three pages, and what is aimed at is around the two boundaries between them.
const ARENA: usize = 3 * PAGE;
const ROUNDS: usize = 60_000;

unsafe extern "C" {
    /// Load x0-x29 and sp from `regs`, call `code`, and put them back there.
    fn run_with(code: *const u32, regs: *mut [u64; 32]);
}

// x30 is the link register of the call and the one that finds its way back, so
// the instructions under test do not use it. No signal may come in between: the
// stack pointer is whatever the round says.
global_asm!(
    ".text",
    ".balign 4",
    ".global run_with",
    "run_with:",
    "stp x29, x30, [sp, #-96]!",
    "stp x19, x20, [sp, #16]",
    "stp x21, x22, [sp, #32]",
    "stp x23, x24, [sp, #48]",
    "stp x25, x26, [sp, #64]",
    "stp x27, x28, [sp, #80]",
    "adrp x9, RUN_STATE",
    "add x9, x9, :lo12:RUN_STATE",
    "mov x10, sp",
    "stp x10, x1, [x9]",
    "str x0, [x9, #16]",
    "mov x30, x1",
    "ldr x0, [x30, #248]",
    "mov sp, x0",
    "ldp x0, x1, [x30]",
    "ldp x2, x3, [x30, #16]",
    "ldp x4, x5, [x30, #32]",
    "ldp x6, x7, [x30, #48]",
    "ldp x8, x9, [x30, #64]",
    "ldp x10, x11, [x30, #80]",
    "ldp x12, x13, [x30, #96]",
    "ldp x14, x15, [x30, #112]",
    "ldp x16, x17, [x30, #128]",
    "ldp x18, x19, [x30, #144]",
    "ldp x20, x21, [x30, #160]",
    "ldp x22, x23, [x30, #176]",
    "ldp x24, x25, [x30, #192]",
    "ldp x26, x27, [x30, #208]",
    "ldp x28, x29, [x30, #224]",
    "adrp x30, RUN_STATE",
    "ldr x30, [x30, :lo12:RUN_STATE + 16]",
    "blr x30",
    "adrp x30, RUN_STATE",
    "ldr x30, [x30, :lo12:RUN_STATE + 8]",
    "stp x0, x1, [x30]",
    "stp x2, x3, [x30, #16]",
    "stp x4, x5, [x30, #32]",
    "stp x6, x7, [x30, #48]",
    "stp x8, x9, [x30, #64]",
    "stp x10, x11, [x30, #80]",
    "stp x12, x13, [x30, #96]",
    "stp x14, x15, [x30, #112]",
    "stp x16, x17, [x30, #128]",
    "stp x18, x19, [x30, #144]",
    "stp x20, x21, [x30, #160]",
    "stp x22, x23, [x30, #176]",
    "stp x24, x25, [x30, #192]",
    "stp x26, x27, [x30, #208]",
    "stp x28, x29, [x30, #224]",
    "mov x0, sp",
    "str x0, [x30, #248]",
    "adrp x9, RUN_STATE",
    "ldr x10, [x9, :lo12:RUN_STATE]",
    "mov sp, x10",
    "ldp x19, x20, [sp, #16]",
    "ldp x21, x22, [sp, #32]",
    "ldp x23, x24, [sp, #48]",
    "ldp x25, x26, [sp, #64]",
    "ldp x27, x28, [sp, #80]",
    "ldp x29, x30, [sp], #96",
    "ret",
    ".bss",
    ".balign 16",
    "RUN_STATE: .skip 32",
    ".text",
);

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 32) % n
    }
}

/// What an instruction does, for the model.
#[derive(Clone, Copy, Debug)]
struct Access {
    insn: u32,
    load: bool,
    /// Bytes of each register transferred, and how many there are.
    bytes: usize,
    regs: [u32; 2],
    count: usize,
    /// Sign-extended, to 64 bits or to 32.
    signed: Option<bool>,
    rn: u32,
    /// From the base to the address, and to what goes back to the base.
    at: i64,
    back: Option<i64>,
}

/// An instruction made of random fields, with the register offset it needs put
/// into `x`.
fn make(r: &mut Random, x: &mut [u64; 32]) -> Access {
    let reg = |r: &mut Random| [0, 1, 2, 3, 7, 11, 12, 19, 22, 24, 27, 28, 29, 31, 31][r.below(15) as usize];
    loop {
        let (rn, rt, rt2) = (reg(r), reg(r), reg(r));
        let fields = rn << 5 | rt;
        if r.below(3) == 0 {
            // A pair.
            let (opc, mode, load) = (r.below(3) as u32, r.below(4) as u32, r.below(2) == 1);
            if opc == 1 && (!load || mode == 0) || load && rt == rt2 {
                continue;
            }
            let write_back = mode == 1 || mode == 3;
            if write_back && rn != 31 && (rn == rt || rn == rt2) {
                continue;
            }
            let bytes = if opc == 2 { 8 } else { 4 };
            let imm7 = r.below(128) as i64 - 64;
            let offset = imm7 * bytes as i64;
            return Access {
                insn: opc << 30 | 0x2800_0000 | mode << 23 | (load as u32) << 22 | (imm7 as u32 & 0x7f) << 15 | rt2 << 10 | fields,
                load,
                bytes,
                regs: [rt, rt2],
                count: 2,
                signed: (opc == 1).then_some(true),
                rn,
                at: if mode == 1 { 0 } else { offset },
                back: write_back.then_some(offset),
            };
        }
        let (size, opc) = (r.below(4) as u32, r.below(4) as u32);
        if size == 3 && opc >= 2 || size == 2 && opc == 3 {
            continue;
        }
        let one = Access {
            insn: 0,
            load: opc != 0,
            bytes: 1 << size,
            regs: [rt, 31],
            count: 1,
            signed: (opc >= 2).then_some(opc == 2),
            rn,
            at: 0,
            back: None,
        };
        let common = size << 30 | opc << 22 | fields;
        match r.below(3) {
            0 => {
                let far = r.below(4) == 0;
                let imm12 = r.below(if far { 512 } else { 32 }) as u32;
                return Access { insn: 0x3900_0000 | common | imm12 << 10, at: (imm12 as i64) << size, ..one };
            }
            1 => {
                // Unscaled, post-indexed, unprivileged and pre-indexed.
                let mode = r.below(4) as u32;
                let write_back = mode == 1 || mode == 3;
                if write_back && rn == rt && rn != 31 {
                    continue;
                }
                let imm9 = r.below(512) as i64 - 256;
                return Access {
                    insn: 0x3800_0000 | common | (imm9 as u32 & 0x1ff) << 12 | mode << 10,
                    at: if mode == 1 { 0 } else { imm9 },
                    back: write_back.then_some(imm9),
                    ..one
                };
            }
            _ => {
                let (rm, option, scaled) = (reg(r), [2, 3, 6, 7][r.below(4) as usize], r.below(2) as u32);
                if rm == rn && rm != 31 {
                    continue;
                }
                // A small index with the top half that its extend is to ignore.
                let index = r.below(256) as i64 - 128;
                if rm != 31 {
                    x[rm as usize] = match option {
                        2 => r.next() << 32 | r.below(256),
                        6 => r.next() << 32 | index as u32 as u64,
                        _ => index as u64,
                    };
                }
                let value = if rm == 31 { 0 } else { x[rm as usize] };
                let extended = match option {
                    2 => value as u32 as i64,
                    6 => value as i32 as i64,
                    _ => value as i64,
                };
                return Access {
                    insn: 0x3820_0800 | common | rm << 16 | option << 13 | scaled << 12,
                    at: extended << if scaled == 1 { size } else { 0 },
                    ..one
                };
            }
        }
    }
}

fn main() {
    let mut h = Harness::new();
    h.group("load and store forms");
    // SAFETY: fresh mappings; the code page is written through one view that is
    // executable too, as a JIT's is.
    let (code, arena) = unsafe {
        let map = |len, prot| libc::mmap(std::ptr::null_mut(), len, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
        let rw = libc::PROT_READ | libc::PROT_WRITE;
        (map(PAGE, rw | libc::PROT_EXEC).cast::<u32>(), map(ARENA, rw).cast::<u8>())
    };
    assert!(code.addr() as isize > 0 && arena.addr() as isize > 0);
    let mut r = Random(0x1234_5678_9abc_def1);
    let mut straddled = 0;
    let mut wrong = 0;
    let mut want = vec![0u8; ARENA];
    for round in 0..ROUNDS {
        // Again and again at the same addresses in the page, so that code is
        // rewritten where some was compiled.
        let mut x = [0u64; 32];
        x.iter_mut().for_each(|x| *x = r.next());
        let a = make(&mut r, &mut x);
        let total = a.bytes * a.count;
        // Aim, half the time across a boundary, and see what base that takes.
        let to = if r.below(2) == 0 {
            PAGE * (1 + r.below(2) as usize) - 1 - r.below(total as u64) as usize
        } else {
            PAGE + r.below(PAGE as u64) as usize
        };
        let mut base = (arena.addr() + to) as i64 - a.at;
        if a.rn == 31 {
            base &= !15;
        }
        let address = (base + a.at) as usize;
        let offset = address - arena.addr();
        assert!(offset + total <= ARENA);
        straddled += usize::from(offset / PAGE != (offset + total - 1) / PAGE);
        // The top byte is no part of an address, and stays what it was.
        let tag = if r.below(4) == 0 { r.next() << 56 } else { 0 };
        x[a.rn as usize] = base as u64 | tag;

        // SAFETY: the arena, which only this writes between runs.
        let memory = unsafe { std::slice::from_raw_parts_mut(arena, ARENA) };
        let near = offset.saturating_sub(64)..(offset + total + 64).min(ARENA);
        memory[near.clone()].iter_mut().for_each(|b| *b = r.next() as u8);
        want[near.clone()].copy_from_slice(&memory[near.clone()]);

        let mut after = x;
        for i in 0..a.count {
            let at = offset + i * a.bytes;
            let reg = a.regs[i] as usize;
            if a.load {
                let mut word = [0u8; 8];
                word[..a.bytes].copy_from_slice(&memory[at..at + a.bytes]);
                let unused = 64 - 8 * a.bytes as u32;
                let raw = u64::from_le_bytes(word);
                let value = match a.signed {
                    None => raw,
                    Some(wide) => {
                        let v = ((raw << unused) as i64 >> unused) as u64;
                        if wide { v } else { v as u32 as u64 }
                    }
                };
                if reg != 31 {
                    after[reg] = value;
                }
            } else {
                let value = if reg == 31 { 0 } else { x[reg] };
                want[at..at + a.bytes].copy_from_slice(&value.to_le_bytes()[..a.bytes]);
            }
        }
        if let Some(back) = a.back {
            after[a.rn as usize] = x[a.rn as usize].wrapping_add(back as u64);
        }

        let mut got = x;
        // SAFETY: two words in the code page, made visible as the architecture
        // has it; the instruction stays inside the arena.
        unsafe {
            let at = code.add(2 * (round % 512));
            at.write_volatile(a.insn);
            at.add(1).write_volatile(0xd65f_03c0); // ret
            std::arch::asm!("dc cvau, {0}", "dsb ish", "ic ivau, {0}", "dsb ish", "isb", in(reg) at);
            run_with(at, &mut got);
        }
        // SAFETY: as above.
        let memory = unsafe { std::slice::from_raw_parts(arena, ARENA) };
        let registers = (0..32).filter(|&i| i != 30 && got[i] != after[i]).collect::<Vec<_>>();
        let bytes = near.clone().filter(|&i| memory[i] != want[i]).map(|i| i as i64 - offset as i64).collect::<Vec<_>>();
        if !registers.is_empty() || !bytes.is_empty() {
            wrong += 1;
            if wrong <= 10 {
                println!("  {:#010x} {a:?} at page offset {:#x}", a.insn, offset % PAGE);
                for i in registers {
                    println!("    x{i}: {:#x}, and should be {:#x} (was {:#x})", got[i], after[i], x[i]);
                }
                if !bytes.is_empty() {
                    println!("    memory differs at {bytes:?} from the address");
                }
            }
        }
    }
    check!(h, wrong == 0, "{wrong} of {ROUNDS} instructions did something else");
    check!(h, straddled > ROUNDS / 8, "and {straddled} of them straddled two pages");
    std::process::exit(h.finish());
}
