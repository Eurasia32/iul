//! Loads and stores near the edges of a page that may be read and not written, and of
//! one that may be neither.
//!
//! An engine finds out from one comparison that an address is in the page it has
//! cached, that the whole access is, and that the page may be used so. The addresses
//! that would make it answer wrongly are the ones at the edges, with a page of another
//! kind on the other side; so here is every start within forty bytes of one, for each
//! width there is, with the pages looked at before in each of the ways that can fill
//! a cache, and with a tag in the top byte and without.
//!
//! What to expect is worked out from the four pages, and passes on a real arm64 CPU.

use guest_tests::{Harness, check};
use std::arch::asm;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

const PAGE: usize = 4096;
/// The pages: may this one be read, may it be written.
const PAGES: [(bool, bool); 4] = [(true, true), (true, false), (true, true), (false, false)];

/// Where the fault was, or 0.
static FAULT: AtomicU64 = AtomicU64::new(0);

/// Goes on behind the instruction that faulted.
extern "C" fn on_fault(_: i32, info: *mut libc::siginfo_t, context: *mut libc::c_void) {
    unsafe {
        FAULT.store((*info).si_addr() as u64, SeqCst);
        (*context.cast::<libc::ucontext_t>()).uc_mcontext.pc += 4;
    }
}

/// An access of `bytes`: what is stored, or what the load leaves there.
type Access = unsafe fn(u64, &mut [u64; 4]);

macro_rules! access {
    ($insn:literal) => {{
        unsafe fn access(at: u64, v: &mut [u64; 4]) {
            unsafe {
                asm!(
                    "ldp q0, q1, [{v}]", "ldp x10, x11, [{v}]",
                    $insn,
                    // What was loaded, a general register's or a vector one's.
                    "stp q0, q1, [{v}]", "cbz {general}, 2f", "stp x10, x11, [{v}]", "2:",
                    v = in(reg) v, general = in(reg) u64::from(!$insn.contains('q')), in("x9") at,
                    out("x10") _, out("x11") _, out("v0") _, out("v1") _,
                );
            }
        }
        access as Access
    }};
}

fn main() {
    let mut h = Harness::new();
    let base = unsafe {
        let mut act: libc::sigaction = std::mem::zeroed();
        act.sa_sigaction = on_fault as *const () as usize;
        act.sa_flags = libc::SA_SIGINFO;
        libc::sigaction(libc::SIGSEGV, &act, std::ptr::null_mut());
        libc::mmap(std::ptr::null_mut(), 5 * PAGE, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0).cast::<u8>()
    };
    let fill = |i: usize| (i * 7 % 251) as u8;
    let protect = |page: usize, prot: i32| unsafe { assert_eq!(libc::mprotect(base.add(page * PAGE).cast(), PAGE, prot), 0) };
    for i in 0..4 * PAGE {
        unsafe { base.add(i).write(fill(i)) };
    }
    protect(1, libc::PROT_READ);
    protect(3, libc::PROT_NONE);

    let looked_at: [(&str, fn(*mut u8)); 4] = [
        ("as they are", |_| ()),
        ("after a change to another page", |base| unsafe {
            for prot in [libc::PROT_READ, libc::PROT_READ | libc::PROT_WRITE] {
                libc::mprotect(base.add(4 * PAGE).cast(), PAGE, prot);
            }
        }),
        ("after reading them", |base| (0..3).for_each(|p| unsafe { _ = base.add(p * PAGE + 64).read_volatile() })),
        ("after a write to the two that may be", |base| {
            for p in [0, 2] {
                unsafe { base.add(p * PAGE + 64).write_volatile((((p * PAGE + 64) * 7) % 251) as u8) };
            }
        }),
    ];
    let accesses: [(&str, usize, Access, Access); 8] = [
        ("byte", 1, access!("ldrb w10, [x9]"), access!("strb w10, [x9]")),
        ("halfword", 2, access!("ldrh w10, [x9]"), access!("strh w10, [x9]")),
        ("word", 4, access!("ldr w10, [x9]"), access!("str w10, [x9]")),
        ("doubleword", 8, access!("ldr x10, [x9]"), access!("str x10, [x9]")),
        ("pair of words", 8, access!("ldp w10, w11, [x9]"), access!("stp w10, w11, [x9]")),
        ("pair", 16, access!("ldp x10, x11, [x9]"), access!("stp x10, x11, [x9]")),
        ("quadword", 16, access!("ldr q0, [x9]"), access!("str q0, [x9]")),
        ("pair of quadwords", 32, access!("ldp q0, q1, [x9]"), access!("stp q0, q1, [x9]")),
    ];
    let mut n = 0;
    for (name, bytes, load, store) in accesses {
        h.group(name);
        for (how, look) in looked_at {
            for (writes, tag) in [(false, 0), (true, 0), (false, 0x5a), (true, 0xff)] {
                let mut wrong = Vec::new();
                for start in (1..4).flat_map(|p| p * PAGE - 40..p * PAGE + 40) {
                    n += 1;
                    look(base);
                    let at = base as u64 + start as u64;
                    let refused = (start..start + bytes).find(|i| if writes { !PAGES[i / PAGE].1 } else { !PAGES[i / PAGE].0 });
                    FAULT.store(0, SeqCst);
                    let mut value = [0x0123_4567_89ab_cdefu64, 0x1f2e_3d4c_5b6a_7988, 0x8877_6655_4433_2211, 0xfedc_ba98_7654_3210];
                    let given: Vec<u8> = value.iter().flat_map(|v| v.to_ne_bytes()).collect();
                    unsafe { if writes { store(at | tag << 56, &mut value) } else { load(at | tag << 56, &mut value) } };
                    let fault = FAULT.load(SeqCst);
                    if fault != refused.map_or(0, |i| base as u64 + i as u64) {
                        wrong.push(format!("{start:#x}: a fault at {:#x}", fault.wrapping_sub(base as u64)));
                    }
                    // What is in memory where it may be looked at, and what was loaded.
                    let near = start - 8..(start + bytes + 8).min(3 * PAGE);
                    for i in near {
                        let stored = writes && refused.is_none() && (start..start + bytes).contains(&i);
                        let kept = refused.is_some() && (start..start + bytes).contains(&i) && PAGES[i / PAGE].1;
                        let is = unsafe { base.add(i).read() };
                        // A store that faults may have stored what comes before the fault.
                        if !kept && is != if stored { given[pair_offset(name, i - start)] } else { fill(i) } {
                            wrong.push(format!("{start:#x}: {is:#x} at {i:#x}"));
                        }
                        if PAGES[i / PAGE].1 {
                            unsafe { base.add(i).write(fill(i)) };
                        }
                    }
                    if !writes && refused.is_none() {
                        let loaded: Vec<u8> = value.iter().flat_map(|v| v.to_ne_bytes()).collect();
                        if (0..bytes).any(|i| loaded[pair_offset(name, i)] != fill(start + i)) {
                            wrong.push(format!("{start:#x}: loaded {value:x?}"));
                        }
                    }
                }
                let what = if writes { "stores" } else { "loads" };
                check!(h, wrong.is_empty(), "{what} {how}, tag {tag:#x}: {} wrong, first {:?}", wrong.len(), wrong.first());
            }
        }
    }

    // A null pointer to a structure, written through after a page that may not be
    // written has been read whose address leads to the same place in a cache. For any
    // cache that takes the low bits of the page's number, or mixes the thirteen above
    // into them, one of these does.
    h.group("a null pointer");
    for page in [0x1000_0000usize, 0x0200_1000, 0x1000_8000] {
        let there = unsafe {
            libc::mmap(page as *mut _, PAGE, libc::PROT_READ, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE, -1, 0)
        };
        if there as usize != page {
            println!("  something is at {page:#x} already");
            continue;
        }
        for offset in [0, 1, 8, 16, 4000] {
            FAULT.store(u64::MAX, SeqCst);
            let value = unsafe {
                _ = (page as *const u8).read_volatile();
                accesses[3].3(offset, &mut [!0; 4]);
                (page as *const [u64; 512]).read_volatile()
            };
            check!(h, FAULT.load(SeqCst) == offset && value.iter().all(|&v| v == 0), "a store at {offset}, with {page:#x} read before: {:#x}", FAULT.load(SeqCst));
        }
    }
    println!("  {n} accesses");
    std::process::exit(h.finish());
}

/// Where byte `i` of an access is in the registers: the second word of a pair of them is
/// in a register of its own.
fn pair_offset(name: &str, i: usize) -> usize {
    if name == "pair of words" && i >= 4 { i + 4 } else { i }
}
