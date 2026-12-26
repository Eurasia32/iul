//! Tests for signal frame offsets, round-trips, and hostile records.

use super::*;
use alloc::vec;

/// The aarch64 Linux ABI, stated rather than derived.
///
/// Every number here was a bug at some point, and three of them were bugs
/// that a struct definition made invisible. `sizeof` cannot be asked to
/// justify itself; this can.
#[test]
fn the_offsets_are_the_ones_linux_fixes() {
    assert_eq!(
        INFO_OFFSET, 0,
        "the siginfo is first, and libgcc's unwinder finds it there"
    );
    assert_eq!(INFO_SIZE, 128, "the guest's siginfo_t is 128 bytes");
    assert_eq!(UC_OFFSET, 128, "the ucontext follows it");
    assert_eq!(UC_STACK, 16);
    assert_eq!(UC_SIGMASK, 40);
    assert_eq!(
        UC_MCONTEXT, 176,
        "sigcontext is aligned(16): libc's ucontext_t and Go's runtime.ucontext both put it at 176"
    );
    assert_eq!(STACK_BYTES, 24, "guest stack_t is 24 bytes");
    assert_eq!(STACK_SIZE, 16, "stack_t's size is at 16");
    assert_eq!(SC_REGS, 8, "sigcontext's regs follow fault_address");
    assert_eq!(SC_PC, 264);
    assert_eq!(SC_PSTATE, 272);
    assert_eq!(SC_RESERVED, 288, "__reserved is aligned(16)");
    assert_eq!(SIGCONTEXT_BYTES, 4384, "guest sigcontext is 4384 bytes");
    assert_eq!(FPSIMD_SIZE, 528, "guest fpsimd_context is 528 bytes");
    assert_eq!(FRAME_SIZE, 128 + 176 + 4384);
    assert!(FRAME_SIZE.is_multiple_of(16), "the frame keeps sp 16-aligned");
}

fn parsed(frame: &[u8]) -> Frame {
    decode(frame.try_into().expect("a whole frame"), FRAME_SIZE)
}

fn sample() -> Regs {
    let mut r = Regs::default();
    for (i, reg) in r.regs.iter_mut().enumerate() {
        *reg = 0x1000 + i as u64;
    }
    r.sp = 0xffff_0000;
    r.pc = 0xdead_beef;
    r.pstate = 0x6000_0000;
    r.fault_address = 0xbad_add4;
    r.fpsr = 0x1234;
    r.fpcr = 0x5678;
    for (i, vreg) in r.vregs.iter_mut().enumerate() {
        *vreg = (i as u128) << 96 | 0xabcd;
    }
    r
}

/// `struct sigframe_regs` in `kernel/sigframe.h` mirrors [`Regs`], and the
/// C asserts these same three numbers. Either side changing alone is then
/// a build failure rather than a frame the other half reads at the wrong
/// offsets -- which is the class of defect this crate exists to remove.
#[test]
fn the_c_mirror_of_regs_cannot_drift() {
    assert_eq!(core::mem::size_of::<Regs>(), 800);
    assert_eq!(core::mem::offset_of!(Regs, fpsr), 280);
    assert_eq!(core::mem::offset_of!(Regs, vregs), 288);
}

#[test]
fn a_frame_round_trips() {
    let regs = sample();
    let stack = Stack {
        sp: 0x7000,
        flags: 1,
        size: 0x4000,
    };
    let info = [0xABu8; INFO_SIZE];
    let mut buf = vec![0u8; FRAME_SIZE];
    encode(&mut buf, &info, stack, 0xdead_0000_beef_0000, &regs);

    let got = parsed(&buf);
    assert_eq!(got.regs, regs);
    assert_eq!(got.stack, stack);
    assert_eq!(got.sigmask, Some(0xdead_0000_beef_0000));
    assert!(got.valid);
}

/// The siginfo goes in whole. It used to be written 48 bytes at a time
/// because the union it lived in ended there, so a caller that had filled
/// its 128-byte buffer with a pattern read most of the pattern back.
#[test]
fn the_whole_siginfo_lands_in_the_frame() {
    let info: [u8; INFO_SIZE] = core::array::from_fn(|i| i as u8);
    let mut buf = vec![0u8; FRAME_SIZE];
    encode(&mut buf, &info, Stack::default(), 0, &Regs::default());
    assert_eq!(&buf[..INFO_SIZE], &info[..]);
}

/// Only the prefix that carries something is written; the tail of the
/// reserved area is not touched. The frame is still FRAME_SIZE, because
/// that is what `sp` moves by.
#[test]
fn the_write_stops_after_the_terminator() {
    let mut buf = vec![0x5Au8; FRAME_SIZE];
    let n = encode(
        &mut buf,
        &[0u8; INFO_SIZE],
        Stack::default(),
        0,
        &Regs::default(),
    );
    assert!(n < FRAME_SIZE, "the whole frame need not be written: {n}");
    assert_eq!(n, 128 + 176 + 288 + 528 + 8);
    assert!(
        buf[n..].iter().all(|&b| b == 0x5A),
        "the tail was written to"
    );
    // And what was written still parses, which is the only thing the
    // shorter write may not break.
    assert!(parsed(&buf).valid);
}

/// FPSIMD need not be the first record. The C read it from offset 0 and
/// checked its magic, so a frame with anything ahead of it — Linux writes
/// an `esr_context` for a fault — lost the guest's floating-point state.
#[test]
fn fpsimd_is_found_after_another_record() {
    let regs = sample();
    let mut buf = vec![0u8; FRAME_SIZE];
    encode(&mut buf, &[0u8; INFO_SIZE], Stack::default(), 0, &regs);

    // Rebuild the chain as {esr, fpsimd, terminator}.
    let res = UC_OFFSET + UC_MCONTEXT + SC_RESERVED;
    let fpsimd: alloc::vec::Vec<u8> = buf[res..res + FPSIMD_SIZE].to_vec();
    const ESR_SIZE: usize = 16;
    put_u32(&mut buf, res, ESR_MAGIC);
    put_u32(&mut buf, res + 4, ESR_SIZE as u32);
    put_u64(&mut buf, res + 8, 0x9600_0000);
    buf[res + ESR_SIZE..res + ESR_SIZE + FPSIMD_SIZE].copy_from_slice(&fpsimd);
    put_u32(&mut buf, res + ESR_SIZE + FPSIMD_SIZE, 0);
    put_u32(&mut buf, res + ESR_SIZE + FPSIMD_SIZE + 4, 0);

    let got = parsed(&buf);
    assert!(
        got.valid,
        "fpsimd was not found behind the esr record"
    );
    assert_eq!(got.regs.vregs, regs.vregs);
    assert_eq!(got.regs.fpcr, regs.fpcr);
}

/// Each chain Linux refuses, one change away from one that it takes: what `sigreturn_probe`
/// has of a real kernel. The general registers are there either way, and the floating-point
/// ones only of a frame that is one.
#[test]
fn a_chain_that_makes_no_sense_is_no_frame() {
    let with = |change: &dyn Fn(&mut [u8])| {
        let mut buf = vec![0u8; FRAME_SIZE];
        encode(&mut buf, &[0u8; INFO_SIZE], Stack::default(), 0, &sample());
        change(&mut buf[UC_OFFSET + UC_MCONTEXT + SC_RESERVED..]);
        let got = parsed(&buf);
        assert_eq!((got.regs.regs, got.regs.sp, got.regs.pc), (sample().regs, sample().sp, sample().pc));
        assert_eq!(got.regs.vregs, if got.valid { sample().vregs } else { [0; 32] });
        got.valid
    };
    let record = |at: &mut [u8], magic: u32, size: u32| {
        put_u32(at, 0, magic);
        put_u32(at, 4, size);
    };
    // A second record, and the end after `size` more bytes, or sixteen.
    let then = |magic: u32, size: u32| {
        with(&|records| {
            record(&mut records[FPSIMD_SIZE..], magic, size);
            record(&mut records[FPSIMD_SIZE + 16..], 0, 0);
        })
    };
    assert!(then(0, 0) && then(ESR_MAGIC, 16), "these are");
    assert!(!then(0x1234_5678, 16), "one nobody knows");
    for size in [0, 4, 8, 12, 20, SC_RESERVED_LEN as u32, 0xffff_fff0, u32::MAX] {
        assert!(!then(ESR_MAGIC, size), "of {size} bytes");
    }
    assert!(!then(0, 16), "an end that has a size");
    for magic in [EXTRA_MAGIC, SVE_MAGIC] {
        assert!(!then(magic, 32), "{magic:#x}");
    }
    assert!(!with(&|r| record(r, 0, 0)), "no FPSIMD record");
    for size in [16, FPSIMD_SIZE as u32 - 16, FPSIMD_SIZE as u32 + 16] {
        assert!(!with(&|r| record(r, FPSIMD_MAGIC, size)), "one of {size} bytes");
    }
    assert!(!then(FPSIMD_MAGIC, FPSIMD_SIZE as u32), "two");
    // Records up to the end, and none that says so.
    let full = |r: &mut [u8]| (FPSIMD_SIZE..SC_RESERVED_LEN).step_by(16).for_each(|at| record(&mut r[at..], ESR_MAGIC, 16));
    assert!(!with(&full));
    assert!(with(&|r| {
        full(r);
        record(&mut r[SC_RESERVED_LEN - 16..], 0, 0);
    }));
}

/// The flags are the program's to change, and the rest of `pstate` is not.
#[test]
fn a_pstate_of_another_mode_is_no_frame() {
    let valid = |pstate: u64| {
        let mut buf = vec![0u8; FRAME_SIZE];
        encode(&mut buf, &[0u8; INFO_SIZE], Stack::default(), 0, &Regs { pstate, ..sample() });
        parsed(&buf).valid
    };
    assert!(valid(0) && valid(0xf000_0000) && valid(1 << 24) && valid(1 << 20) && valid(1 << 5));
    for bit in [0, 1, 2, 3, 4, 6, 7, 8, 9] {
        assert!(!valid(1 << bit), "bit {bit}");
    }
}

/// A frame is as long as its records are. What is missing of a shorter one is zeroes, and
/// then it is none.
#[test]
fn a_frame_may_end_after_its_last_record() {
    let mut buf = vec![0u8; FRAME_SIZE];
    let written = encode(&mut buf, &[0u8; INFO_SIZE], Stack::default(), 5, &sample());
    let frame: &[u8; FRAME_SIZE] = buf.as_slice().try_into().unwrap();
    assert_eq!(decode(frame, written), decode(frame, FRAME_SIZE));
    assert_eq!(decode(frame, FRAME_SIZE + 64), decode(frame, FRAME_SIZE));
    assert!(decode(frame, written).valid);
    assert!(!needs_more(frame, written), "complete frame needs no further pages");
    assert!(needs_more(frame, written - 1), "missing terminator byte still needs next page");
    assert!(!decode(frame, written - 1).valid, "the end is not there");
    for there in [UC_OFFSET + UC_MCONTEXT + SC_RESERVED, 512, UC_OFFSET, 0] {
        let mut cut = buf.clone();
        cut[there..].fill(0);
        let got = decode(cut.as_slice().try_into().unwrap(), there);
        assert!(!got.valid);
        assert_eq!(got.sigmask, (there > UC_OFFSET).then_some(5), "{there}");
        assert_eq!(got.regs.sp, if there > UC_OFFSET + UC_MCONTEXT + SC_SP { sample().sp } else { 0 }, "{there}");
    }
}
