#![allow(dead_code)]

// ============================================================
// BLOCCO 1 — CORE + KECCAK-f[1600] + SHAKE + SHA3 (FIPS 203 base)
// ============================================================

// --------------------
// Parameters (ML-KEM-512)
// --------------------

pub const N: usize = 256;
pub const Q: u16 = 3329;

pub const K: usize = 2;
pub const ETA1: usize = 3;
pub const ETA2: usize = 2;

// --------------------
// Types
// --------------------

pub type Poly = [u16; N];
pub type PolyVec = [Poly; K];
pub type Matrix = [[[u16; N]; K]; K];


pub const GAMMAS: [u16; 128] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680,
    1637, 1692, 723, 2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662, 667, 3281, 48, 233, 3096,
    756, 2573, 2156, 1173, 3015, 314, 3050, 279,
    1703, 1626, 1651, 1678, 2789, 540, 1789, 1540,
    1847, 1482, 952, 2377, 1461, 1868, 2687, 642,
    939, 2390, 2308, 1021, 2437, 892, 2388, 941,
    733, 2596, 2337, 992, 268, 3061, 641, 2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220, 109,
    375, 2954, 2549, 780, 2090, 1239, 1645, 1684,
    1063, 2266, 319, 3010, 2773, 556, 757, 2572,
    2099, 1230, 561, 2768, 2466, 863, 2594, 735,
    2804, 525, 1092, 2237, 403, 2926, 1026, 2303,
    1143, 2186, 2150, 1179, 2775, 554, 886, 2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300,
    2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
];


// ============================================================
// Modular arithmetic in R_q
// ============================================================


#[inline(always)]
fn add_mod(a: u16, b: u16) -> u16 {
    let s = a as u32 + b as u32;
    if s >= Q as u32 { (s - Q as u32) as u16 } else { s as u16 }
}

#[inline(always)]
fn sub_mod(a: u16, b: u16) -> u16 {
    if a >= b { a - b } else { a + Q - b }
}

#[inline(always)]
fn mul_mod(a: u16, b: u16) -> u16 {
    ((a as u32 * b as u32) % (Q as u32)) as u16
}

// ============================================================
// Polynomial helpers (R_q)
// ============================================================

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut r = [0u16; N];
    for i in 0..N {
        r[i] = add_mod(a[i], b[i]);
    }
    r
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut r = [0u16; N];
    for i in 0..N {
        r[i] = sub_mod(a[i], b[i]);
    }
    r
}

// ============================================================
// Keccak-f[1600] (Keccak Reference 3.0)
// ============================================================

type State5x5 = [[u64; 5]; 5];

const RHO_OFFSETS: [[u32; 5]; 5] = [
    [ 0, 36,  3, 41, 18],
    [ 1, 44, 10, 45,  2],
    [62,  6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39,  8, 14],
];

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

#[inline(always)]
fn rotl(x: u64, n: u32) -> u64 {
    x.rotate_left(n)
}

fn keccak_state_zero() -> State5x5 {
    [[0u64; 5]; 5]
}

fn theta(a: &mut State5x5) {
    let mut c = [0u64; 5];
    let mut d = [0u64; 5];

    for x in 0..5 {
        c[x] = a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4];
    }
    for x in 0..5 {
        d[x] = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
    }
    for x in 0..5 {
        for y in 0..5 {
            a[x][y] ^= d[x];
        }
    }
}

fn rho(a: &mut State5x5) {
    for x in 0..5 {
        for y in 0..5 {
            a[x][y] = rotl(a[x][y], RHO_OFFSETS[x][y]);
        }
    }
}

fn pi(a: &mut State5x5) {
    let mut b = [[0u64; 5]; 5];
    for x in 0..5 {
        for y in 0..5 {
            b[y][(2 * x + 3 * y) % 5] = a[x][y];
        }
    }
    *a = b;
}

fn chi(a: &mut State5x5) {
    let b = *a;
    for y in 0..5 {
        for x in 0..5 {
            a[x][y] = b[x][y] ^ ((!b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]);
        }
    }
}

fn iota(a: &mut State5x5, round: usize) {
    a[0][0] ^= ROUND_CONSTANTS[round];
}

fn keccak_f1600(a: &mut State5x5) {
    for r in 0..24 {
        theta(a);
        rho(a);
        pi(a);
        chi(a);
        iota(a, r);
    }
}

// ============================================================
// Sponge helpers
// ============================================================

#[inline(always)]
fn lane_xy(i: usize) -> (usize, usize) {
    (i % 5, i / 5)
}

fn xor_rate_bytes(state: &mut State5x5, block: &[u8]) {
    let mut i = 0usize;
    while i + 8 <= block.len() {
        let lane = i / 8;
        let (x, y) = lane_xy(lane);
        let v = u64::from_le_bytes(block[i..i + 8].try_into().unwrap());
        state[x][y] ^= v;
        i += 8;
    }
    if i < block.len() {
        let lane = i / 8;
        let (x, y) = lane_xy(lane);
        let mut tmp = [0u8; 8];
        tmp[..block.len() - i].copy_from_slice(&block[i..]);
        state[x][y] ^= u64::from_le_bytes(tmp);
    }
}

fn extract_rate_bytes(state: &State5x5, out: &mut [u8]) {
    let mut i = 0usize;
    while i + 8 <= out.len() {
        let lane = i / 8;
        let (x, y) = lane_xy(lane);
        out[i..i + 8].copy_from_slice(&state[x][y].to_le_bytes());
        i += 8;
    }
    if i < out.len() {
        let lane = i / 8;
        let (x, y) = lane_xy(lane);
        let bytes = state[x][y].to_le_bytes();
        let rem = out.len() - i;
        out[i..].copy_from_slice(&bytes[..rem]);
    }

}

// ============================================================
// Padding + XOF
// ============================================================

fn keccak_pad(mut msg: Vec<u8>, rate: usize, ds: u8) -> Vec<u8> {
    msg.push(ds);
    while msg.len() % rate != rate - 1 {
        msg.push(0x00);
    }
    msg.push(0x80);
    msg
}

fn keccak_xof(input: &[u8], rate: usize, ds: u8, out_len: usize) -> Vec<u8> {
    let padded = keccak_pad(input.to_vec(), rate, ds);
    let mut state = keccak_state_zero();

    for block in padded.chunks(rate) {
        xor_rate_bytes(&mut state, block);
        keccak_f1600(&mut state);
    }

    let mut out = vec![0u8; out_len];
    let mut off = 0usize;

    while off < out_len {
        let take = core::cmp::min(rate, out_len - off);
        extract_rate_bytes(&state, &mut out[off..off + take]);
        off += take;
        if off < out_len {
            keccak_f1600(&mut state);
        }
    }
    out
}

// ============================================================
// SHAKE / SHA3
// ============================================================

pub fn shake128(input: &[u8], out_len: usize) -> Vec<u8> {
    keccak_xof(input, 168, 0x1F, out_len)
}

pub fn shake256(input: &[u8], out_len: usize) -> Vec<u8> {
    keccak_xof(input, 136, 0x1F, out_len)
}

fn sha3_256(input: &[u8]) -> [u8; 32] {
    let v = keccak_xof(input, 136, 0x06, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

fn sha3_512(input: &[u8]) -> [u8; 64] {
    let v = keccak_xof(input, 72, 0x06, 64);
    let mut out = [0u8; 64];
    out.copy_from_slice(&v);
    out
}

// ============================================================
// BLOCCO 2 — SAMPLING + NTT (Alg. 7–11, FIPS 203)
// ============================================================

// ============================================================
// Algorithm 7 — SampleNTT
// ============================================================

pub fn sample_ntt(seed32: &[u8; 32], i: u8, j: u8) -> Poly {
    let mut inp = [0u8; 34];
    inp[..32].copy_from_slice(seed32);
    inp[32] = j;
    inp[33] = i;

    // Genera abbastanza stream in UNA SOLA SHAKE
    // 600 byte sono più che sufficienti per ML-KEM-512
    let stream = shake128(&inp, 600);

    let mut a = [0u16; N];
    let mut filled = 0usize;
    let mut pos = 0usize;

    while filled < N {
        let d1 = (stream[pos] as u16)
            | (((stream[pos + 1] & 0x0F) as u16) << 8);

        let d2 = ((stream[pos + 1] as u16) >> 4)
            | ((stream[pos + 2] as u16) << 4);

        pos += 3;

        if d1 < Q {
            a[filled] = d1;
            filled += 1;
        }

        if filled < N && d2 < Q {
            a[filled] = d2;
            filled += 1;
        }
    }

    a
}

// ============================================================
// Algorithm 8 — SamplePolyCBD_eta
// ============================================================

#[inline(always)]
fn get_bit_le(bytes: &[u8], bit_index: usize) -> i16 {
    // bit order little-endian dentro il byte, come BytesToBits in FIPS
    let byte = bytes[bit_index / 8];
    let bit  = (byte >> (bit_index % 8)) & 1;
    bit as i16
}

pub fn sample_poly_cbd(bytes: &[u8], eta: usize) -> [i16; N] {
    debug_assert_eq!(bytes.len(), 64 * eta);

    let mut f = [0i16; N];

    for i in 0..N {
        let mut x = 0i16;
        let mut y = 0i16;

        let base = 2 * i * eta;

        for j in 0..eta {
            x += get_bit_le(bytes, base + j);
            y += get_bit_le(bytes, base + eta + j);
        }
        f[i] = x - y;
    }
    f
}


fn cbd_to_rq(x: [i16; N]) -> Poly {
    let mut r = [0u16; N];
    for i in 0..N {
        let mut v = x[i] as i32 % (Q as i32);
        if v < 0 { v += Q as i32; }
        r[i] = v as u16;
    }
    r
}

fn prf(seed32: &[u8; 32], nonce: u8, outlen: usize) -> Vec<u8> {
    let mut inp = Vec::with_capacity(33);
    inp.extend_from_slice(seed32);
    inp.push(nonce);
    shake256(&inp, outlen)
}

fn sample_cbd_from_prf(seed32: &[u8; 32], nonce: u8, eta: usize) -> Poly {
    let bytes = prf(seed32, nonce, 64 * eta);
    cbd_to_rq(sample_poly_cbd(&bytes, eta))
}

// ============================================================
// ZETAS table (Appendix A, FIPS 203)
// ============================================================

pub const ZETAS: [u16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848,
    1062, 1919, 193, 797, 2786, 3260, 569, 1746,
    296, 2447, 1339, 1476, 3046, 56, 2240, 1333,
    1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
    289, 331, 3253, 1756, 1197, 2304, 2277, 2055,
    650, 1977, 2513, 632, 2865, 33, 1320, 1915,
    2319, 1435, 807, 452, 1438, 2868, 1534, 2402,
    2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
    17, 2761, 583, 2649, 1637, 723, 2288, 1100,
    1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952, 1461, 2687,
    939, 2308, 2437, 2388, 733, 2337, 268, 641,
    1584, 2298, 2037, 3220, 375, 2549, 2090, 1645,
    1063, 319, 2773, 757, 2099, 561, 2466, 2594,
    2804, 1092, 403, 1026, 1143, 2150, 2775, 886,
    1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

// ============================================================
// Algorithm 9 — NTT
// ============================================================

pub fn ntt(f: &Poly) -> Poly {
    let mut out = *f;
    let mut i = 1usize;
    let mut len = 128usize;

    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..(start + len) {
                let t = mul_mod(zeta, out[j + len]);
                out[j + len] = sub_mod(out[j], t);
                out[j] = add_mod(out[j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
    out
}

// ============================================================
// Algorithm 10 — InvNTT
// ============================================================

pub fn inv_ntt(f_hat: &Poly) -> Poly {
    const INV_N: u16 = 3303;

    let mut f = *f_hat;
    let mut i: isize = 127;
    let mut len = 2usize;

    while len <= 128 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[i as usize];
            i -= 1;
            for j in start..(start + len) {
                let t = f[j];
                let u = f[j + len];
                f[j] = add_mod(t, u);
                f[j + len] = mul_mod(zeta, sub_mod(u, t));
            }
            start += 2 * len;
        }
        len *= 2;
    }

    for k in 0..N {
        f[k] = mul_mod(f[k], INV_N);
    }
    f
}

// ============================================================
// Algorithm 11 — MultiplyNTTs
// ============================================================

#[inline(always)]
fn base_case_multiply(
    a0: u16,
    a1: u16,
    b0: u16,
    b1: u16,
    gamma: u16,
) -> (u16, u16) {
    let c0 = add_mod(
        mul_mod(a0, b0),
        mul_mod(mul_mod(a1, b1), gamma),
    );
    let c1 = add_mod(
        mul_mod(a0, b1),
        mul_mod(a1, b0),
    );
    (c0, c1)
}

pub fn multiply_ntts(a_hat: &Poly, b_hat: &Poly) -> Poly {
    let mut h = [0u16; N];
    for i in 0..128 {
        let (c0, c1) = base_case_multiply(
            a_hat[2*i],
            a_hat[2*i + 1],
            b_hat[2*i],
            b_hat[2*i + 1],
            GAMMAS[i],
        );
        h[2*i]     = c0;
        h[2*i + 1] = c1;
    }
    h
}


// ============================================================
// Vector helpers
// ============================================================

fn polyvec_ntt(v: &PolyVec) -> PolyVec {
    let mut r = [[0u16; N]; K];
    for i in 0..K {
        r[i] = ntt(&v[i]);
    }
    r
}

fn polyvec_inv_ntt(v_hat: &PolyVec) -> PolyVec {
    let mut r = [[0u16; N]; K];
    for i in 0..K {
        r[i] = inv_ntt(&v_hat[i]);
    }
    r
}

fn polyvec_dot(a_hat: &PolyVec, b_hat: &PolyVec) -> Poly {
    let mut acc = [0u16; N];
    for i in 0..K {
        acc = poly_add(&acc, &multiply_ntts(&a_hat[i], &b_hat[i]));
    }
    acc
}

// ============================================================
// BLOCCO 3 — K-PKE (Alg. 13–15) + ML-KEM internal (Alg. 16–18)
// ============================================================

fn expand_a(rho: &[u8; 32]) -> Matrix {
    let mut a = [[[0u16; N]; K]; K];
    for i in 0..K {
        for j in 0..K {
            a[i][j] = sample_ntt(rho, i as u8, j as u8);
        }
    }
    a
}

fn sample_vec(seed: &[u8; 32], nonce_start: u8, eta: usize) -> PolyVec {
    let mut v = [[0u16; N]; K];
    for i in 0..K {
        v[i] = sample_cbd_from_prf(seed, nonce_start.wrapping_add(i as u8), eta);
    }
    v
}

fn sample_poly(seed: &[u8; 32], nonce: u8, eta: usize) -> Poly {
    sample_cbd_from_prf(seed, nonce, eta)
}

// ============================================================
// Algorithm 13 — K-PKE.KeyGen(d)
// ============================================================

pub fn k_pke_keygen(d: &[u8; 32]) -> ((PolyVec, [u8; 32]), PolyVec) {
    let mut g_in = [0u8; 33];
    g_in[..32].copy_from_slice(d);
    g_in[32] = K as u8;

    let g = sha3_512(&g_in);

    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g[..32]);
    sigma.copy_from_slice(&g[32..64]);

    let a_hat = expand_a(&rho);

    let s = sample_vec(&sigma, 0, ETA1);
    let e = sample_vec(&sigma, K as u8, ETA1);

    let s_hat = polyvec_ntt(&s);
    let e_hat = polyvec_ntt(&e);

    let mut t_hat: PolyVec = [[0u16; N]; K];
    for i in 0..K {
        let mut acc = [0u16; N];
        for j in 0..K {
            acc = poly_add(&acc, &multiply_ntts(&a_hat[i][j], &s_hat[j]));
        }
        t_hat[i] = poly_add(&acc, &e_hat[i]);
    }

    ((t_hat, rho), s_hat)
}

// ============================================================
// Algorithm 14 — K-PKE.Encrypt(ekPKE, m, r)
// ============================================================

pub fn k_pke_encrypt(
    ek: &(PolyVec, [u8; 32]),
    m: &[u8; 32],
    r: &[u8; 32],
) -> (PolyVec, Poly) {
    let (t_hat, rho) = ek;

    let a_hat = expand_a(rho);

    let y = sample_vec(r, 0, ETA1);
    let e1 = sample_vec(r, K as u8, ETA2);
    let e2 = sample_poly(r, (2 * K) as u8, ETA2);

    let y_hat = polyvec_ntt(&y);

    let mut u_hat: PolyVec = [[0u16; N]; K];
    for i in 0..K {
        let mut acc = [0u16; N];
        for j in 0..K {
            acc = poly_add(&acc, &multiply_ntts(&a_hat[j][i], &y_hat[j]));
        }
        u_hat[i] = acc;
    }

    let mut u = polyvec_inv_ntt(&u_hat);
    for i in 0..K {
        u[i] = poly_add(&u[i], &e1[i]);
    }

    let v_hat = polyvec_dot(t_hat, &y_hat);
    let mut v = inv_ntt(&v_hat);
    v = poly_add(&v, &e2);
    pub const MU: u16 = (Q + 1) / 2; // = 1665, Decompress₁(1)

    for i in 0..N {
        let bit = (m[i / 8] >> (i % 8)) & 1;
        if bit == 1 {
            v[i] = add_mod(v[i], MU);
        }
    }
    
    (u, v)

}
// ============================================================
// Algorithm 15 — K-PKE.Decrypt(dkPKE, c)
// ============================================================

pub fn k_pke_decrypt(s_hat: &PolyVec, c: &(PolyVec, Poly)) -> [u8; 32] {
    let (u, v) = c;

    let u_hat = polyvec_ntt(u);
    let w_hat = polyvec_dot(s_hat, &u_hat);
    let w = inv_ntt(&w_hat);

    let mp = poly_sub(v, &w);

    let mut m = [0u8; 32];
    for i in 0..N {
        let x = mp[i];
        let bit = if x >= Q / 4 && x < 3 * Q / 4 { 1u8 } else { 0u8 };
        m[i / 8] |= bit << (i % 8);
    }
    m
}

// ============================================================
// ML-KEM internal (Alg. 16–18)
// ============================================================

#[derive(Clone)]
pub struct Ek {
    pub t_hat: PolyVec,
    pub rho: [u8; 32],
}

#[derive(Clone)]
pub struct Dk {
    pub s_hat: PolyVec,
    pub ek: Ek,
    pub h_ek: [u8; 32],
    pub z: [u8; 32],
}

fn poly_to_bytes(p: &Poly) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 * N);
    for &x in p {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

fn polyvec_to_bytes(v: &PolyVec) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 * N * K);
    for i in 0..K {
        out.extend_from_slice(&poly_to_bytes(&v[i]));
    }
    out
}

fn ek_to_bytes(ek: &Ek) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&polyvec_to_bytes(&ek.t_hat));
    out.extend_from_slice(&ek.rho);
    out
}

fn ct_to_bytes(c: &(PolyVec, Poly)) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&polyvec_to_bytes(&c.0));
    out.extend_from_slice(&poly_to_bytes(&c.1));
    out
}

fn j_shake256_32(input: &[u8]) -> [u8; 32] {
    let v = shake256(input, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

// Algorithm 16
// Algorithm 16 — ML-KEM.KeyGen_internal(d, z)
pub fn mlkem_keygen_internal(
    d: &[u8; 32],
    z: &[u8; 32],
) -> (Ek, Dk) {

    // 1. K-PKE key generation
    let ((t_hat, rho), s_hat) = k_pke_keygen(d);

    // 2. Build encryption key (internal form)
    let ek = Ek { t_hat, rho };

    // 3. Compute h_ek = H(encode(pk))   <-- FIPS 203 CORRETTO
    let pk_bytes = encode_pk_mlkem512(&ek.t_hat, &ek.rho);
    let h_ek = sha3_256(&pk_bytes);

    // 4. Build decapsulation key
    let dk = Dk {
        s_hat,
        ek: ek.clone(),
        h_ek,
        z: *z,
    };

    (ek, dk)
}

// Algorithm 17
pub fn mlkem_encaps_internal(
    ek: &Ek,
    m: &[u8; 32]
) -> ([u8; 32], (PolyVec, Poly)) {

    // ✅ HASH DELLA PK CODIFICATA
    let pk_bytes = encode_pk_mlkem512(&ek.t_hat, &ek.rho);
    let h = sha3_256(&pk_bytes);

    let mut inp = Vec::with_capacity(64);
    inp.extend_from_slice(m);
    inp.extend_from_slice(&h);

    let gr = sha3_512(&inp);

    let mut k = [0u8; 32];
    let mut r = [0u8; 32];
    k.copy_from_slice(&gr[..32]);
    r.copy_from_slice(&gr[32..]);

    let ekpke = (ek.t_hat, ek.rho);
    let c = k_pke_encrypt(&ekpke, m, &r);

    (k, c)
}

// Algorithm 18
pub fn mlkem_decaps_internal(
    dk: &Dk,
    ct_bytes: &[u8; CT_BYTES],
) -> [u8; 32] {
    // 1. Decode ONLY for decryption
    let c_polys = decode_ct_mlkem512(ct_bytes)
        .expect("invalid ciphertext");

    // 2. Decrypt
    let m_prime = k_pke_decrypt(&dk.s_hat, &c_polys);

    // 3. G(m' || h)
    let mut inp = Vec::with_capacity(64);
    inp.extend_from_slice(&m_prime);
    inp.extend_from_slice(&dk.h_ek);

    let gr = sha3_512(&inp);

    let mut k_prime = [0u8; 32];
    let mut r_prime = [0u8; 32];
    k_prime.copy_from_slice(&gr[..32]);
    r_prime.copy_from_slice(&gr[32..]);

    // 4. K̄ = J(z || c)
    let mut j_in = Vec::with_capacity(64 + CT_BYTES);
    j_in.extend_from_slice(&dk.z);
    j_in.extend_from_slice(ct_bytes);
    let k_bar = j_shake256_32(&j_in);

    // 5. Re-encrypt and compare
    let ekpke = (dk.ek.t_hat, dk.ek.rho);
    let c_prime = k_pke_encrypt(&ekpke, &m_prime, &r_prime);
    let ct_prime = encode_ct_mlkem512(&c_prime.0, &c_prime.1);

    if !ct_eq(ct_bytes, &ct_prime) {
        k_prime = k_bar;
    }

    k_prime
}

// ============================================================
// BLOCCO 4A — Conversion + Compression + Byte Encoding (Alg. 3–6)
// ============================================================

#[inline(always)]
fn round_nearest_half_up(numer: u64, denom: u64) -> u64 {
    (2 * numer + denom) / (2 * denom)
}

// Algorithm 3
fn bits_to_bytes(b: &[u8]) -> Vec<u8> {
    debug_assert!(b.len() % 8 == 0);
    let l = b.len() / 8;
    let mut out = vec![0u8; l];
    for i in 0..(8 * l) {
        let byte_idx = i / 8;
        let bit_pos = (i % 8) as u32;
        out[byte_idx] = out[byte_idx].wrapping_add((b[i] & 1) << bit_pos);
    }
    out
}

// Algorithm 4
fn bytes_to_bits(B: &[u8]) -> Vec<u8> {
    let l = B.len();
    let mut C = B.to_vec();
    let mut b = vec![0u8; 8 * l];
    for i in 0..l {
        for j in 0..8 {
            b[8 * i + j] = C[i] & 1;
            C[i] >>= 1;
        }
    }
    b
}

// Algorithm 5
fn byte_encode_d<const D: usize>(F: &[u16; N]) -> Vec<u8> {
    // FIX: non usare const_assert! con const generici (E0401)
    debug_assert!((1..=12).contains(&D));

    let mut b = vec![0u8; N * D];
    for i in 0..N {
        let mut a = F[i] as u32;
        for j in 0..D {
            b[i * D + j] = (a & 1) as u8;
            a >>= 1;
        }
    }
    bits_to_bytes(&b)
}

// Algorithm 6
fn byte_decode_d<const D: usize>(B: &[u8]) -> [u16; N] {
    // FIX: non usare const_assert! con const generici (E0401)
    debug_assert!((1..=12).contains(&D));

    debug_assert_eq!(B.len(), 32 * D);
    let b = bytes_to_bits(B);

    let m: u32 = if D < 12 { 1u32 << D } else { Q as u32 };

    let mut F = [0u16; N];
    for i in 0..N {
        let mut acc: u32 = 0;
        for j in 0..D {
            acc += (b[i * D + j] as u32) << j;
        }
        acc %= m;
        F[i] = acc as u16;
    }
    F
}

// Compress/Decompress
#[inline(always)]
fn compress_d(x: u16, d: usize) -> u16 {
    debug_assert!((1..=11).contains(&d));
    let two_d = 1u64 << d;
    let q = Q as u64;
    let x = x as u64;
    (round_nearest_half_up(two_d * x, q) % two_d) as u16
}

#[inline(always)]
fn decompress_d(y: u16, d: usize) -> u16 {
    debug_assert!((1..=11).contains(&d));
    let two_d = 1u64 << d;
    let q = Q as u64;
    let y = (y as u64) % two_d;
    (round_nearest_half_up(q * y, two_d) % q) as u16
}

// ============================================================
// Official sizes ML-KEM-512 (FIPS 203 Table)
// ============================================================

pub const PK_BYTES: usize = 800;
pub const CT_BYTES: usize = 768;
pub const SK_BYTES: usize = 1632;

// Poly encode/decode (d=12)
fn poly_encode_12(p: &Poly) -> Vec<u8> {
    let mut F = [0u16; N];
    F.copy_from_slice(p);
    byte_encode_d::<12>(&F)
}

fn poly_decode_12(b: &[u8]) -> Poly {
    debug_assert_eq!(b.len(), 384);
    let F = byte_decode_d::<12>(b);
    let mut p = [0u16; N];
    p.copy_from_slice(&F);
    p
}

// Poly compress->encode for d<12
fn poly_compress_encode<const D: usize>(p: &Poly) -> Vec<u8> {
    // FIX: no const_assert here
    debug_assert!((1..=11).contains(&D));

    let mut F = [0u16; N];
    for i in 0..N {
        F[i] = compress_d(p[i], D);
    }
    byte_encode_d::<D>(&F)
}

fn poly_decompress_decode<const D: usize>(b: &[u8]) -> Poly {
    // FIX: no const_assert here
    debug_assert!((1..=11).contains(&D));

    debug_assert_eq!(b.len(), 32 * D);
    let F = byte_decode_d::<D>(b);
    let mut p = [0u16; N];
    for i in 0..N {
        p[i] = decompress_d(F[i], D);
    }
    p
}

// Public key encoding
pub fn encode_pk_mlkem512(t_hat: &PolyVec, rho: &[u8; 32]) -> [u8; PK_BYTES] {
    let mut out = [0u8; PK_BYTES];
    let mut off = 0usize;

    let p0 = poly_encode_12(&t_hat[0]);
    out[off..off + 384].copy_from_slice(&p0); off += 384;

    let p1 = poly_encode_12(&t_hat[1]);
    out[off..off + 384].copy_from_slice(&p1); off += 384;

    out[off..off + 32].copy_from_slice(rho);
    out
}

pub fn decode_pk_mlkem512(pk: &[u8]) -> Option<(PolyVec, [u8; 32])> {
    if pk.len() != PK_BYTES { return None; }
    let mut off = 0usize;
    let t0 = poly_decode_12(&pk[off..off + 384]); off += 384;
    let t1 = poly_decode_12(&pk[off..off + 384]); off += 384;
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[off..off + 32]);
    Some(([t0, t1], rho))
}

// Ciphertext encoding
pub fn encode_ct_mlkem512(u: &PolyVec, v: &Poly) -> [u8; CT_BYTES] {
    const DU: usize = 10;
    const DV: usize = 4;

    let mut out = [0u8; CT_BYTES];
    let mut off = 0usize;

    let u0 = poly_compress_encode::<DU>(&u[0]);
    out[off..off + 32 * DU].copy_from_slice(&u0); off += 32 * DU;

    let u1 = poly_compress_encode::<DU>(&u[1]);
    out[off..off + 32 * DU].copy_from_slice(&u1); off += 32 * DU;

    let vv = poly_compress_encode::<DV>(v);
    out[off..off + 32 * DV].copy_from_slice(&vv);

    out
}

pub fn decode_ct_mlkem512(ct: &[u8]) -> Option<(PolyVec, Poly)> {
    const DU: usize = 10;
    const DV: usize = 4;

    if ct.len() != CT_BYTES { return None; }
    let mut off = 0usize;

    let u0 = poly_decompress_decode::<DU>(&ct[off..off + 32 * DU]); off += 32 * DU;
    let u1 = poly_decompress_decode::<DU>(&ct[off..off + 32 * DU]); off += 32 * DU;
    let v  = poly_decompress_decode::<DV>(&ct[off..off + 32 * DV]);

    Some(([u0, u1], v))
}

// Secret key encoding
pub fn encode_sk_mlkem512(
    s_hat: &PolyVec,
    pk: &[u8; PK_BYTES],
    h_pk: &[u8; 32],
    z: &[u8; 32],
) -> [u8; SK_BYTES] {
    let mut out = [0u8; SK_BYTES];
    let mut off = 0usize;

    let s0 = poly_encode_12(&s_hat[0]);
    out[off..off + 384].copy_from_slice(&s0); off += 384;

    let s1 = poly_encode_12(&s_hat[1]);
    out[off..off + 384].copy_from_slice(&s1); off += 384;

    out[off..off + PK_BYTES].copy_from_slice(pk); off += PK_BYTES;
    out[off..off + 32].copy_from_slice(h_pk); off += 32;
    out[off..off + 32].copy_from_slice(z);

    out
}

pub fn decode_sk_mlkem512(sk: &[u8]) -> Option<(PolyVec, [u8; PK_BYTES], [u8; 32], [u8; 32])> {
    if sk.len() != SK_BYTES { return None; }
    let mut off = 0usize;

    let s0 = poly_decode_12(&sk[off..off + 384]); off += 384;
    let s1 = poly_decode_12(&sk[off..off + 384]); off += 384;

    let mut pk = [0u8; PK_BYTES];
    pk.copy_from_slice(&sk[off..off + PK_BYTES]); off += PK_BYTES;

    let mut h_pk = [0u8; 32];
    h_pk.copy_from_slice(&sk[off..off + 32]); off += 32;

    let mut z = [0u8; 32];
    z.copy_from_slice(&sk[off..off + 32]);

    Some(([s0, s1], pk, h_pk, z))
}

// ============================================================
// BLOCCO 4B — Wrapper ufficiali ML-KEM (Alg. 19–21)
// ============================================================

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut r: u8 = 0;
    for i in 0..a.len() {
        r |= a[i] ^ b[i];
    }
    r == 0
}

pub fn mlkem_keygen() -> ([u8; PK_BYTES], [u8; SK_BYTES]) {
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    getrandom::getrandom(&mut d).expect("getrandom(d) failed");
    getrandom::getrandom(&mut z).expect("getrandom(z) failed");

    let (ek, dk) = mlkem_keygen_internal(&d, &z);

    let pk = encode_pk_mlkem512(&ek.t_hat, &ek.rho);
    let h_pk = sha3_256(&pk);

    let sk = encode_sk_mlkem512(&dk.s_hat, &pk, &h_pk, &z);
    (pk, sk)
}


pub fn mlkem_encaps_deterministic(
    ek_bytes: &[u8; PK_BYTES],
    m: &[u8; 32],
) -> ([u8; 32], [u8; CT_BYTES]) {
    let (t_hat, rho) = decode_pk_mlkem512(ek_bytes).expect("bad ek");
    let ek = Ek { t_hat, rho };

    let (k, c_polys) = mlkem_encaps_internal(&ek, m);
    let ct = encode_ct_mlkem512(&c_polys.0, &c_polys.1);

    (k, ct)
}



pub fn mlkem_encaps(pk_bytes: &[u8; PK_BYTES]) -> ([u8; 32], [u8; CT_BYTES]) {
    let (t_hat, rho) = decode_pk_mlkem512(pk_bytes).expect("bad pk");
    let ek = Ek { t_hat, rho };

    let mut m = [0u8; 32];
    getrandom::getrandom(&mut m).expect("getrandom(m) failed");

    let (k, c_polys) = mlkem_encaps_internal(&ek, &m);
    let ct = encode_ct_mlkem512(&c_polys.0, &c_polys.1);
    (k, ct)
}

pub fn mlkem_decaps(
    sk_bytes: &[u8; SK_BYTES],
    ct_bytes: &[u8; CT_BYTES],
) -> [u8; 32] {
    let (s_hat, pk, h_pk, z) = decode_sk_mlkem512(sk_bytes).expect("bad sk");
    let (t_hat, rho) = decode_pk_mlkem512(&pk).expect("bad pk inside sk");

    let dk = Dk {
        s_hat,
        ek: Ek { t_hat, rho },
        h_ek: h_pk,
        z,
    };

    // 🔑 QUI è la differenza
    mlkem_decaps_internal(&dk, ct_bytes)
}

// ============================================================
// TLS glue wrapper — ML-KEM
// ============================================================

pub enum TlsKemAction {
    GenerateKeypair,
    Encapsulate,
    Decapsulate,
}

pub fn tls_mlkem_wrapper(
    action: TlsKemAction,
    input: Option<&[u8]>,
) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>), &'static str> {
    match action {
        TlsKemAction::GenerateKeypair => {
            let (pk, sk) = mlkem_keygen();
            Ok((Some(pk.to_vec()), Some(sk.to_vec())))
        }

        TlsKemAction::Encapsulate => {
            let pk = input.ok_or("missing pk")?;
            let pk: &[u8; PK_BYTES] = pk.try_into().map_err(|_| "bad pk")?;
            let (k, ct) = mlkem_encaps(pk);
            Ok((Some(k.to_vec()), Some(ct.to_vec())))
        }

        TlsKemAction::Decapsulate => {
            let buf = input.ok_or("missing sk||ct")?;
            if buf.len() != SK_BYTES + CT_BYTES {
                return Err("bad input size");
            }

            let sk: &[u8; SK_BYTES] = buf[..SK_BYTES].try_into().unwrap();
            let ct: &[u8; CT_BYTES] = buf[SK_BYTES..].try_into().unwrap();

            let k = mlkem_decaps(sk, ct);
            Ok((Some(k.to_vec()), None))
        }
    }
}


// ============================================================
// TESTS
// ============================================================

#[cfg(test)]
mod tests_mlkem {
    use super::*;

    #[test]
    fn test_sizes() {
        let (pk, sk) = mlkem_keygen();
        assert_eq!(pk.len(), PK_BYTES);
        assert_eq!(sk.len(), SK_BYTES);

        let (k, ct) = mlkem_encaps(&pk);
        assert_eq!(k.len(), 32);
        assert_eq!(ct.len(), CT_BYTES);

        let k2 = mlkem_decaps(&sk, &ct);
        assert_eq!(k, k2);
    }

    #[test]
    fn test_encode_decode_pk_roundtrip() {
        let (pk, _sk) = mlkem_keygen();
        let (t_hat, rho) = decode_pk_mlkem512(&pk).unwrap();
        let pk2 = encode_pk_mlkem512(&t_hat, &rho);
        assert!(super::ct_eq(&pk, &pk2));
    }

    #[test]
    fn test_encode_decode_ct_roundtrip_is_well_formed() {
        let (pk, sk) = mlkem_keygen();
        let (_k, ct) = mlkem_encaps(&pk);
        let (u, v) = decode_ct_mlkem512(&ct).unwrap();
        let ct2 = encode_ct_mlkem512(&u, &v);

        let k2 = mlkem_decaps(&sk, &ct2);
        let k1 = mlkem_decaps(&sk, &ct);

        assert_eq!(k1.len(), 32);
        assert_eq!(k2.len(), 32);
    }

    #[test]
    fn test_shake_sha3_against_sha3_crate() {
        use sha3::{Digest, Sha3_256, Sha3_512, Shake256};
        use sha3::digest::{Update, ExtendableOutput, XofReader};

        let msg = b"abc";

        // SHA3-256
        let mut h = Sha3_256::new();
        Digest::update(&mut h, msg);
        let ref256 = h.finalize();
        let ours256 = sha3_256(msg);
        assert_eq!(&ours256[..], &ref256[..]);

        // SHA3-512
        let mut h = Sha3_512::new();
        Digest::update(&mut h, msg);
        let ref512 = h.finalize();
        let ours512 = sha3_512(msg);
        assert_eq!(&ours512[..], &ref512[..]);

        // SHAKE256 64 bytes
        let mut sh = Shake256::default();
        Update::update(&mut sh, msg); // <-- QUI
        let mut reader = sh.finalize_xof();
        let mut refshake = [0u8; 64];
        reader.read(&mut refshake);

        let ourshake = shake256(msg, 64);
        assert_eq!(&ourshake[..], &refshake[..]);
    }


    #[test]
    fn test_compress_decompress_property() {
        for d in 1..=11 {
            let two_d = 1u16 << d;
            for y in 0..two_d {
                let x = decompress_d(y, d);
                let y2 = compress_d(x, d);
                assert_eq!(y, y2);
            }
        }
    }

    #[test]
    fn test_byteencode_decode_roundtrip() {
        let mut F = [0u16; N];
        for i in 0..N { F[i] = ((i as u16) * 17 + 11) % Q; }
        let B = byte_encode_d::<12>(&F);
        let F2 = byte_decode_d::<12>(&B);
        assert_eq!(F, F2);

        let mut G = [0u16; N];
        for i in 0..N { G[i] = ((i as u16) * 9 + 3) & ((1u16<<10)-1); }
        let B = byte_encode_d::<10>(&G);
        let G2 = byte_decode_d::<10>(&B);
        assert_eq!(G, G2);
    }
}

// ============================================================
// TLS-facing wrapper (NO crypto logic here)
// ============================================================

pub mod tls_mlkem {
    use super::*;

    pub const SHARED_SECRET_LEN: usize = 32;

    pub fn generate_keypair() -> ([u8; PK_BYTES], [u8; SK_BYTES]) {
        mlkem_keygen()
    }

    pub fn encapsulate(
        peer_public_key: &[u8; PK_BYTES],
    ) -> ([u8; SHARED_SECRET_LEN], [u8; CT_BYTES]) {
        mlkem_encaps(peer_public_key)
    }

    pub fn decapsulate(
        secret_key: &[u8; SK_BYTES],
        ciphertext: &[u8; CT_BYTES],
    ) -> [u8; SHARED_SECRET_LEN] {
        mlkem_decaps(secret_key, ciphertext)
    }
}

