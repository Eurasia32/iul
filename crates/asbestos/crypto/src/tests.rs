//! Every expected value here was **measured on an arm64 CPU**, not recited.
//!
//! `tests/guest/src/bin/crypto_probe.rs` computes each of these with the real
//! instruction; running it in an arm64 container on this machine prints the
//! answers, and they are transcribed here. That matters because the first
//! attempt at testing this used FIPS-197 constants written from memory, and
//! four of them were the AES state serialised the wrong way round — they
//! failed against the hardware before the emulator was ever reached.
//!
//! To regenerate:
//!
//! ```text
//! cd tests/guest && cargo build --release --target aarch64-unknown-linux-musl --bin crypto_probe
//! docker run --rm --platform linux/arm64 \
//!     -v "$PWD/target/aarch64-unknown-linux-musl/release:/t:ro" alpine /t/crypto_probe
//! ```

use super::*;

fn h(s: &str) -> [u8; 16] {
    let b: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    b.try_into().unwrap()
}

const ABCD: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

const D2: [u64; 2] = [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210];
const N2: [u64; 2] = [0x1111_2222_3333_4444, 0x8000_0000_0000_0001];
const M2: [u64; 2] = [0xdead_beef_cafe_babe, 0x0000_0000_0000_002a];

fn ramp(f: impl Fn(usize) -> u8) -> [u8; 16] {
    std::array::from_fn(f)
}

#[test]
fn sha3_matches_the_hardware() {
    let a = ramp(|i| i as u8);
    let b = ramp(|i| (i as u8).wrapping_mul(3));
    let c = ramp(|i| 0xff ^ i as u8);
    assert_eq!(sha3::eor3(a, b, c), h("fffcf9f6f3f0edeae7e4e1dedbd8d5d2"));
    assert_eq!(sha3::bcax(a, b, c), h("00000002000004020000000a08080402"));
    assert_eq!(sha3::rax1(N2, M2), [0xac4a5ffda6ce3139, 0x8000000000000055]);
    assert_eq!(
        sha3::xar(N2, M2, 17),
        [0xff7d67de4e66fce6, 0x0015c00000000000]
    );
}

#[test]
fn sha512_matches_the_hardware() {
    // Values from `tests/integration/probe-baseline/crypto_probe.txt`, measured
    // on Apple Silicon with the native FEAT_SHA512 instructions.
    assert_eq!(sha512::h(D2, N2, M2), [0xce59_cdd8_6ab9_289c, 0x7f7f_3a98_8b54_3211]);
    assert_eq!(sha512::h2(D2, N2, M2), [0xa1d8_46d8_deb9_5bb5, 0x919f_d4f1_9954_0c78]);
    assert_eq!(sha512::su0(D2, N2), [0x6f90_7deb_1d5c_b34d, 0x4b98_5d0f_f621_29fe]);
    assert_eq!(sha512::su1(D2, N2, M2), [0xc016_dc12_89bd_3204, 0x00dc_ea98_7654_3246]);
}

/// Full FIPS 180-4 SHA-512("abc") driven exclusively by the four instruction
/// helpers, verifying that no error cancels across the 80 rounds.
#[test]
fn sha512_compress_abc_matches_fips_180_4() {
    const K: [u64; 80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ];
    let iv: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    // "abc" padded to a 1024-bit block (16 big-endian u64 words).
    let mut w = [0u64; 80];
    w[0] = 0x6162_6380_0000_0000;
    w[15] = 24;
    for i in (16..80).step_by(2) {
        let su0 = sha512::su0([w[i - 16], w[i - 15]], [w[i - 14], w[i - 13]]);
        let su1 = sha512::su1(su0, [w[i - 2], w[i - 1]], [w[i - 7], w[i - 6]]);
        w[i] = su1[0];
        w[i + 1] = su1[1];
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = iv;
    for i in (0..80).step_by(2) {
        let t0 = h.wrapping_add(K[i]).wrapping_add(w[i]);
        let t1 = g.wrapping_add(K[i + 1]).wrapping_add(w[i + 1]);
        let qh = sha512::h([t1, t0], [f, g], [d, e]);
        let qh2 = sha512::h2(qh, [c, d], [a, b]);
        let e1 = qh[1].wrapping_add(d);
        let e2 = qh[0].wrapping_add(c);
        let a1 = qh2[1];
        let a2 = qh2[0];
        h = f;
        g = e;
        f = e1;
        e = e2;
        d = b;
        c = a;
        b = a1;
        a = a2;
    }
    let out = [
        iv[0].wrapping_add(a), iv[1].wrapping_add(b), iv[2].wrapping_add(c), iv[3].wrapping_add(d),
        iv[4].wrapping_add(e), iv[5].wrapping_add(f), iv[6].wrapping_add(g), iv[7].wrapping_add(h),
    ];
    assert_eq!(
        out,
        [
            0xddaf35a193617aba, 0xcc417349ae204131, 0x12e6fa4e89a97ea2, 0x0a9eeee64b55d39a,
            0x2192992a274fc1a8, 0x36ba3c23a3feebbd, 0x454d4423643ce80e, 0x2a9ac94fa54ca49f,
        ]
    );
}

#[test]
fn crc32_matches_the_hardware() {
    // Values from `tests/integration/probe-baseline/crypto_probe.txt`.
    let acc = 0xffff_ffff;
    let x = 0x0123_4567_89ab_cdef;
    assert_eq!(crc32::update(acc, x, 1, false), 0x1d48_ef9b);
    assert_eq!(crc32::update(acc, x, 2, false), 0x8215_bc2e);
    assert_eq!(crc32::update(acc, x, 4, false), 0x1047_2a38);
    assert_eq!(crc32::update(acc, x, 8, false), 0xbbc4_1db8);
    assert_eq!(crc32::update(acc, x, 1, true), 0x10a1_3890);
    assert_eq!(crc32::update(acc, x, 2, true), 0xee1d_3738);
    assert_eq!(crc32::update(acc, x, 4, true), 0xee8c_8012);
    assert_eq!(crc32::update(acc, x, 8, true), 0x9a4f_27dc);

    // Standard "123456789" check values for IEEE CRC-32 and Castagnoli CRC-32C.
    let mut ieee = 0xffff_ffffu32;
    let mut cast = 0xffff_ffffu32;
    for &b in b"123456789" {
        ieee = crc32::update(ieee, u64::from(b), 1, false);
        cast = crc32::update(cast, u64::from(b), 1, true);
    }
    assert_eq!(!ieee, 0xcbf4_3926);
    assert_eq!(!cast, 0xe306_9283);
}

/// `XAR` rotates by `imm & 63`, and 0 must not be a 64-bit shift — which in
/// Rust would be a panic in debug and unspecified in release. The C guarded it
/// with an explicit `if (n == 0) return x` and `rotate_right` does the same
/// thing without one.
#[test]
fn xar_by_zero_is_a_plain_xor() {
    assert_eq!(sha3::xar(N2, M2, 0), [N2[0] ^ M2[0], N2[1] ^ M2[1]]);
    assert_eq!(
        sha3::xar(N2, M2, 64),
        [N2[0] ^ M2[0], N2[1] ^ M2[1]],
        "and 64 wraps to 0"
    );
}

#[test]
fn sm3_and_sm4_match_the_hardware() {
    // Apple Silicon implements neither FEAT_SM3 nor FEAT_SM4, so `crypto_probe`
    // prints "no FEAT_SM3" there. SM3's is the definition worked out by hand, and
    // what qemu answers; it pinned what the C did until 2026-12-26, which was wrong
    // in the last word. SM4's is what the C did, and qemu agrees with that one.
    assert_eq!(
        sm::sm3partw1(ABCD, [5, 6, 7, 8], [9, 10, 11, 12]),
        [0xf4f1b0b5, 0x3df8387e, 0x8a0c4ec9, 0x9c0ffe65]
    );
    assert_eq!(
        sm::sm4e(ABCD, [5, 6, 7, 8]),
        [0x9cbacc4d, 0x420e6a7b, 0x0726ee59, 0x6feadc79]
    );
}

#[test]
fn pmull_matches_the_hardware() {
    assert_eq!(
        pmull::mul64(0x0123_4567_89ab_cdef, 1),
        0x0123_4567_89ab_cdef
    );
    // x^3+x+1 squared in GF(2)[x] is x^6+x^2+1: the bits spread out.
    assert_eq!(pmull::mul64(0b1011, 0b1011), 0b1000101);
    assert_eq!(
        pmull::mul64(u64::MAX, u64::MAX),
        0x5555_5555_5555_5555_5555_5555_5555_5555
    );
}

/// The `slow_call` entries do nothing but read, call and write back — which
/// is exactly what makes them worth one test rather than one each.
#[test]
fn the_c_entry_points_read_and_write_the_registers_they_name() {
    // `RAX1 V3, V1, V2` through the register file, as the `slow_call` gadget
    // reaches it.
    let mut cpu = emu_abi::cpu_state::default();
    cpu.fp[1].d = N2;
    cpu.fp[2].d = M2;
    unsafe { crate::slow::slow_rax1(&mut cpu, std::ptr::null_mut(), 0, 3 | (1 << 8) | (2 << 16)) };
    assert_eq!(cpu.fp[3].d, sha3::rax1(N2, M2));

    // SHA-512 slow_call entries read Vd/Vn/Vm and write Vd back, including
    // when source and destination alias.
    cpu.fp[10].d = D2;
    cpu.fp[11].d = N2;
    cpu.fp[12].d = M2;
    unsafe { crate::slow::slow_sha512h(&mut cpu, std::ptr::null_mut(), 0, 10 | (11 << 8) | (12 << 16)) };
    assert_eq!(cpu.fp[10].d, sha512::h(D2, N2, M2));
    cpu.fp[10].d = D2;
    unsafe { crate::slow::slow_sha512h2(&mut cpu, std::ptr::null_mut(), 0, 10 | (11 << 8) | (12 << 16)) };
    assert_eq!(cpu.fp[10].d, sha512::h2(D2, N2, M2));
    cpu.fp[10].d = D2;
    unsafe { crate::slow::slow_sha512su0(&mut cpu, std::ptr::null_mut(), 0, 10 | (11 << 8)) };
    assert_eq!(cpu.fp[10].d, sha512::su0(D2, N2));
    cpu.fp[10].d = D2;
    unsafe { crate::slow::slow_sha512su0(&mut cpu, std::ptr::null_mut(), 0, 10 | (10 << 8)) };
    assert_eq!(cpu.fp[10].d, sha512::su0(D2, D2), "rd == rn alias");
    cpu.fp[10].d = D2;
    unsafe { crate::slow::slow_sha512su1(&mut cpu, std::ptr::null_mut(), 0, 10 | (11 << 8) | (12 << 16)) };
    assert_eq!(cpu.fp[10].d, sha512::su1(D2, N2, M2));

    // CRC32 slow_call truncates Wn to 32 bits, zeroes the upper 32 bits of Xd,
    // handles rd == rn == rm aliasing, and treats register 31 as XZR.
    cpu.regs[0] = u64::MAX;
    cpu.regs[1] = 0xdead_beef_ffff_ffff;
    cpu.regs[2] = 0x0123_4567_89ab_cdef;
    // CRC32CX W0, W1, X2: rd=0, size_log2=3 (8 bytes), castagnoli=1.
    unsafe { crate::slow::slow_crc32(&mut cpu, std::ptr::null_mut(), 0, (1 << 8) | (2 << 16) | (3 << 24) | (1 << 26)) };
    assert_eq!(cpu.regs[0], 0x0000_0000_9a4f_27dc);
    // rd == rn == rm alias (CRC32W W2, W2, W2).
    cpu.regs[2] = 0x1234_5678_9abc_def0;
    unsafe { crate::slow::slow_crc32(&mut cpu, std::ptr::null_mut(), 0, 2 | (2 << 8) | (2 << 16) | (2 << 24)) };
    assert_eq!(cpu.regs[2], u64::from(crc32::update(0x9abc_def0, 0x1234_5678_9abc_def0, 4, false)));
    // WZR as source reads 0; WZR as destination leaves other registers untouched.
    unsafe { crate::slow::slow_crc32(&mut cpu, std::ptr::null_mut(), 0, 3 | (31 << 8) | (31 << 16)) };
    assert_eq!(cpu.regs[3], 0);
    unsafe { crate::slow::slow_crc32(&mut cpu, std::ptr::null_mut(), 0, 31 | (1 << 8) | (2 << 16)) };
    assert_eq!(cpu.regs[1], 0xdead_beef_ffff_ffff);
}

/// A register file whose byte `i` is `i`, as the table tests read it.
fn numbered_file() -> emu_abi::cpu_state {
    let mut cpu = emu_abi::cpu_state::default();
    for (r, v) in cpu.fp.iter_mut().enumerate() {
        *v = emu_abi::arm64_vreg::from_bytes(std::array::from_fn(|i| (r * 16 + i) as u8));
    }
    cpu
}

/// `TBL Vd, {Vn..}, Vm` and `TBX` as their operand words: `rd | rn << 8 |
/// rm << 16 | len << 24 | q << 28`.
fn lookup(cpu: &mut emu_abi::cpu_state, tbx: bool, rd: u64, rn: u64, rm: u64, len: u64) -> [u8; 16] {
    let arg = rd | (rn << 8) | (rm << 16) | (len << 24) | (1 << 28);
    let f = if tbx { crate::slow::slow_tbx } else { crate::slow::slow_tbl };
    unsafe { f(cpu, std::ptr::null_mut(), 0, arg) };
    cpu.fp[rd as usize].bytes()
}

/// `TBL` and `TBX` differ only in what an out-of-range index does, and both
/// wrap from `v31` to `v0`.
#[test]
fn the_table_lookups_differ_only_past_the_end() {
    // A one-register table at v2, and indices half in range and half not, in
    // v5; the destination v9 starts as 0x5a everywhere.
    let idx: [u8; 16] = std::array::from_fn(|i| if i < 8 { (15 - i) as u8 } else { 200 });
    for (tbx, rest, what) in [(false, 0, "tbl zeroes an index past the table"), (true, 0x5a, "tbx leaves it")] {
        let mut cpu = numbered_file();
        cpu.fp[5] = emu_abi::arm64_vreg::from_bytes(idx);
        cpu.fp[9] = emu_abi::arm64_vreg::from_bytes([0x5a; 16]);
        let want: [u8; 16] = std::array::from_fn(|i| if i < 8 { (32 + 15 - i) as u8 } else { rest });
        assert_eq!(lookup(&mut cpu, tbx, 9, 2, 5, 0), want, "{what}");
    }
}

/// A table starting at `v31` runs off the end of the register file and wraps
/// to `v0`. Nothing in the guest suite reaches this, and it was pointer
/// arithmetic against the file's base until the lookup took the file itself.
#[test]
fn a_table_at_the_end_of_the_register_file_wraps_to_v0() {
    let mut cpu = numbered_file();
    // Index 16 is the first byte of the *second* table register, which is v0.
    cpu.fp[5] = emu_abi::arm64_vreg::from_bytes([16; 16]);
    assert_eq!(lookup(&mut cpu, false, 9, 31, 5, 1), [0u8; 16], "v0's first byte, not one past the file");
}
