//! The AArch64 cryptographic, CRC32 and permute instructions, in software.
//!
//! The `slow_call` entries in [`slow`] read guest registers from `cpu_state`,
//! compute the instruction in pure Rust (or base ARMv8.0+AES intrinsics for
//! `PMULL`/`TBL`), and write the destination back. Everything above the iOS 13
//! Apple A9 host floor (`armv8-a+crypto`, which has AES/PMULL/SHA-1/SHA-256
//! and lacks CRC32, SHA-3 and SHA-512) lives here so a guest using an
//! advertised HWCAP never executes an unsupported host instruction.
//!
//! # Why these are worth having at all
//!
//! `AT_HWCAP` tells a guest which extensions the CPU has, and every crypto
//! library on aarch64 branches on it: OpenSSL, BoringSSL, Go's `crypto`, the
//! Rust `sha2` and `sha3` crates. A bit that is set means the library emits
//! these instructions instead of a table-driven fallback several times slower.
//!
//! Until 2026-09-02 the interpreter advertised only `AES` and `PMULL` while
//! implementing SHA-1, SHA-256, SHA-512 and CRC32 as well — so those four were
//! **dead in practice**, correct and never executed, which is why nothing had
//! ever tested them.
//!
//! # Structure, and what is not here
//!
//! Every instruction is a *pure function over arrays* in one of the modules
//! below, and the `slow_call` entry points in [`slow`] do nothing but read
//! the registers, call one, and write it back. That split is the whole point:
//! a function from `[u32; 4]` to `[u32; 4]` can be tested, and the pointer
//! shim has nothing in it to get wrong.
//!
//! The expected values in the tests are **measured, not recited**. They come
//! from running `tests/guest/src/bin/crypto_probe.rs` on real Apple Silicon —
//! the same static aarch64 binary the emulator runs, in an arm64 container, so
//! the CPU executes the instruction these functions imitate. The first attempt
//! at this used FIPS-197 constants written from memory and four of them were
//! the AES state serialised row-major where a `q` register holds it
//! column-major; they failed against the hardware before the emulator was ever
//! reached.

mod tables;
pub mod slow;


// ---------------------------------------------------------------------------
// SHA-3
// ---------------------------------------------------------------------------

pub mod sha3 {
    /// `EOR3 Vd, Vn, Vm, Va` — a three-way xor.
    pub fn eor3(n: [u8; 16], m: [u8; 16], a: [u8; 16]) -> [u8; 16] {
        std::array::from_fn(|i| n[i] ^ m[i] ^ a[i])
    }

    /// `BCAX Vd, Vn, Vm, Va` — `Vn EOR (Vm AND NOT Va)`.
    ///
    /// New on 2026-09-02: nothing decoded it, and it is one of the four
    /// instructions a Keccak round emits, so `AT_HWCAP`'s SHA3 bit could not
    /// be set without it.
    pub fn bcax(n: [u8; 16], m: [u8; 16], a: [u8; 16]) -> [u8; 16] {
        std::array::from_fn(|i| n[i] ^ (m[i] & !a[i]))
    }

    /// `RAX1 Vd.2D, Vn.2D, Vm.2D` — `Vn EOR ROL(Vm, 1)`. New for the same
    /// reason as [`bcax`].
    pub fn rax1(n: [u64; 2], m: [u64; 2]) -> [u64; 2] {
        [n[0] ^ m[0].rotate_left(1), n[1] ^ m[1].rotate_left(1)]
    }

    /// `XAR Vd.2D, Vn.2D, Vm.2D, #imm` — xor, then rotate right.
    ///
    /// Serves both encodings: the SVE one is destructive and passes `vn == vd`,
    /// the Advanced SIMD one names three registers. Only the SVE encoding was
    /// decoded until 2026-09-02.
    pub fn xar(n: [u64; 2], m: [u64; 2], imm: u32) -> [u64; 2] {
        let r = imm & 63;
        [(n[0] ^ m[0]).rotate_right(r), (n[1] ^ m[1]).rotate_right(r)]
    }
}

// ---------------------------------------------------------------------------
// SHA-512 (FEAT_SHA512, ARMv8.2 — Apple A13+ only, absent on A9-A12)
// ---------------------------------------------------------------------------

pub mod sha512 {
    #[inline(always)]
    fn sigma0(x: u64) -> u64 {
        x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
    }

    #[inline(always)]
    fn sigma1(x: u64) -> u64 {
        x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
    }

    #[inline(always)]
    fn big_sigma0(x: u64) -> u64 {
        x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
    }

    #[inline(always)]
    fn big_sigma1(x: u64) -> u64 {
        x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
    }

    #[inline(always)]
    fn ch(x: u64, y: u64, z: u64) -> u64 {
        (x & y) ^ (!x & z)
    }

    #[inline(always)]
    fn maj(x: u64, y: u64, z: u64) -> u64 {
        (x & y) | ((x | y) & z)
    }

    /// `SHA512H Qd, Qn, Vm.2D`.
    pub fn h(d: [u64; 2], n: [u64; 2], m: [u64; 2]) -> [u64; 2] {
        let hi = ch(m[1], n[0], n[1])
            .wrapping_add(big_sigma1(m[1]))
            .wrapping_add(d[1]);
        let tmp = hi.wrapping_add(m[0]);
        let lo = ch(tmp, m[1], n[0])
            .wrapping_add(big_sigma1(tmp))
            .wrapping_add(d[0]);
        [lo, hi]
    }

    /// `SHA512H2 Qd, Qn, Vm.2D`.
    pub fn h2(d: [u64; 2], n: [u64; 2], m: [u64; 2]) -> [u64; 2] {
        let hi = maj(m[1], n[0], m[0])
            .wrapping_add(big_sigma0(m[0]))
            .wrapping_add(d[1]);
        let lo = maj(hi, m[0], m[1])
            .wrapping_add(big_sigma0(hi))
            .wrapping_add(d[0]);
        [lo, hi]
    }

    /// `SHA512SU0 Vd.2D, Vn.2D`.
    pub fn su0(d: [u64; 2], n: [u64; 2]) -> [u64; 2] {
        [
            d[0].wrapping_add(sigma0(d[1])),
            d[1].wrapping_add(sigma0(n[0])),
        ]
    }

    /// `SHA512SU1 Vd.2D, Vn.2D, Vm.2D`.
    pub fn su1(d: [u64; 2], n: [u64; 2], m: [u64; 2]) -> [u64; 2] {
        [
            d[0].wrapping_add(sigma1(n[0])).wrapping_add(m[0]),
            d[1].wrapping_add(sigma1(n[1])).wrapping_add(m[1]),
        ]
    }
}

// ---------------------------------------------------------------------------
// CRC32 / CRC32C (FEAT_CRC32, optional ARMv8.0 — Apple A10+ only, absent on A9)
// ---------------------------------------------------------------------------

pub mod crc32 {
    const fn make_table(poly: u32) -> [u32; 256] {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut b = 0;
            while b < 8 {
                c = if c & 1 != 0 { (c >> 1) ^ poly } else { c >> 1 };
                b += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    }

    /// IEEE 802.3 (CRC-32, reversed polynomial 0xEDB88320).
    static IEEE: [u32; 256] = make_table(0xedb8_8320);
    /// Castagnoli (CRC-32C, reversed polynomial 0x82F63B78).
    static CASTAGNOLI: [u32; 256] = make_table(0x82f6_3b78);

    /// Update `acc` with the low `bytes` (1, 2, 4 or 8) of `val`, LSB first.
    #[inline]
    pub fn update(mut acc: u32, mut val: u64, bytes: usize, castagnoli: bool) -> u32 {
        let table = if castagnoli { &CASTAGNOLI } else { &IEEE };
        for _ in 0..bytes {
            acc = (acc >> 8) ^ table[((acc ^ val as u32) & 0xff) as usize];
            val >>= 8;
        }
        acc
    }
}

// ---------------------------------------------------------------------------
// SM3 and SM4
// ---------------------------------------------------------------------------

pub mod sm {
    use crate::tables::SM4_SBOX;

    pub fn sm3partw1(vd: [u32; 4], vn: [u32; 4], vm: [u32; 4]) -> [u32; 4] {
        let p1 = |r: u32| r ^ r.rotate_left(15) ^ r.rotate_left(23);
        let t: [u32; 4] = std::array::from_fn(|i| vd[i] ^ vn[i]);
        let first = p1(t[0] ^ vm[1].rotate_left(15));
        // The last word is made of the first one finished: it is what comes after
        // these three in the message. It was made of it before `p1` until 2026-12-26.
        let last = p1(t[3] ^ first.rotate_left(15));
        [first, p1(t[1] ^ vm[2].rotate_left(15)), p1(t[2] ^ vm[3].rotate_left(15)), last]
    }

    fn sbox_word(x: u32) -> u32 {
        u32::from_le_bytes(x.to_le_bytes().map(|b| SM4_SBOX[b as usize]))
    }

    /// `SM4E` — four SM4 rounds, one per lane of the round-key vector.
    pub fn sm4e(vd: [u32; 4], vn: [u32; 4]) -> [u32; 4] {
        let [mut r0, mut r1, mut r2, mut r3] = vd;
        for &rk in vn.iter() {
            let mut x = sbox_word(r1 ^ r2 ^ r3 ^ rk);
            x = x ^ x.rotate_left(2) ^ x.rotate_left(10) ^ x.rotate_left(18) ^ x.rotate_left(24);
            x ^= r0;
            r0 = r1;
            r1 = r2;
            r2 = r3;
            r3 = x;
        }
        [r0, r1, r2, r3]
    }
}

// ---------------------------------------------------------------------------
// Carry-less multiply
// ---------------------------------------------------------------------------

pub mod pmull {
    //! Carry-less multiplication, on the host's own `PMULL`.
    //!
    //! Every host this builds for has it: the iOS 13 floor is an A9, which has
    //! the crypto extension, and `aes` and `neon` are on in all three targets'
    //! default features -- checked below rather than assumed. It was a
    //! schoolbook loop until 2026-10-17: 54 ns for a 64-bit product against
    //! 0.4, and `PMULL .8B` 13% slower through `slow_call` than in assembly.

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon", target_feature = "aes")))]
    compile_error!("PMULL needs the host's `aes` and `neon` features");

    /// The instructions, where `#[target_feature]` makes them safe to call.
    mod hw {
        use core::arch::aarch64::{vcreate_p8, vgetq_lane_u64, vmull_p8, vmull_p64, vreinterpretq_u64_p16};

        #[target_feature(enable = "neon,aes")]
        pub(super) fn mul64(a: u64, b: u64) -> u128 {
            vmull_p64(a, b)
        }

        /// Eight byte products, each the halfword at the same index.
        #[target_feature(enable = "neon")]
        pub(super) fn mul8(a: u64, b: u64) -> [u64; 2] {
            let q = vreinterpretq_u64_p16(vmull_p8(vcreate_p8(a), vcreate_p8(b)));
            [vgetq_lane_u64::<0>(q), vgetq_lane_u64::<1>(q)]
        }
    }

    /// Multiply in GF(2)[x].
    #[inline]
    pub fn mul64(a: u64, b: u64) -> u128 {
        // SAFETY: the features `hw` needs are on for every target, as the
        // `compile_error!` above checks.
        unsafe { hw::mul64(a, b) }
    }

    /// Eight byte-by-byte products into eight halfwords. `high` picks the
    /// upper half of each source, which is what `PMULL2` is.
    #[inline]
    pub fn mul8x8(n: [u8; 16], m: [u8; 16], high: bool) -> [u8; 16] {
        let half = |v: [u8; 16]| {
            let (lo, hi) = v.split_at(8);
            u64::from_le_bytes((if high { hi } else { lo }).try_into().expect("eight bytes"))
        };
        // SAFETY: as in `mul64`.
        let [lo, hi] = unsafe { hw::mul8(half(n), half(m)) };
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&lo.to_le_bytes());
        out[8..].copy_from_slice(&hi.to_le_bytes());
        out
    }

    #[cfg(test)]
    mod tests {
        /// The schoolbook definition, as the reference the instruction is
        /// checked against.
        fn reference(a: u64, b: u64) -> u128 {
            (0..64).filter(|i| b >> i & 1 != 0).fold(0, |r, i| r ^ (a as u128) << i)
        }

        #[test]
        fn the_instruction_is_the_definition() {
            let mut x = 0x9e37_79b9_7f4a_7c15u64;
            for _ in 0..10_000 {
                x = x.rotate_left(7) ^ 0x0123_4567;
                let y = x.wrapping_mul(0x2545_f491_4f6c_dd1d);
                assert_eq!(super::mul64(x, y), reference(x, y), "{x:#x} * {y:#x}");
                let (n, m) = ((x as u128 | (y as u128) << 64).to_le_bytes(), (y as u128 | (x as u128) << 64).to_le_bytes());
                for high in [false, true] {
                    let got = super::mul8x8(n, m, high);
                    let off = if high { 8 } else { 0 };
                    for i in 0..8 {
                        let want = reference(n[off + i] as u64, m[off + i] as u64) as u16;
                        assert_eq!(u16::from_le_bytes([got[2 * i], got[2 * i + 1]]), want);
                    }
                }
            }
        }
    }
}

// The `extern "C"` entry points the gadgets called with raw pointers into the
// FP register file were here until 2026-10-17; every instruction above is a
// `slow_call` into [`slow`] now.

#[cfg(test)]
mod tests;
