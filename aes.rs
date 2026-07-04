#![allow(dead_code)]

// ============================================================
// AES-256-GCM — embedded friendly, TLS-grade
// ============================================================

// --------------------
// Public API
// --------------------

pub enum AesGcmAction {
    Encrypt,
    Decrypt,
}

/// Heap-using convenience API (compatibile col tuo codice attuale)
pub fn aes256gcm_process(
    action: AesGcmAction,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, &'static str> {
    match action {
        AesGcmAction::Encrypt => {
            let (ct, tag) = aes256gcm_encrypt(key, nonce, aad, data);
            let mut out = ct;
            out.extend_from_slice(&tag);
            Ok(out)
        }
        AesGcmAction::Decrypt => {
            if data.len() < 16 {
                return Err("data too short");
            }
            let (ct, tag) = data.split_at(data.len() - 16);
            let tag: &[u8; 16] = tag.try_into().unwrap();
            let mut out = vec![0u8; ct.len()];
            aes256gcm_decrypt_into(key, nonce, aad, ct, tag, &mut out)?;
            Ok(out)
        }
    }
}

// --------------------
// NO-ALLOC API (USARE NEL PARSER TLS)
// --------------------

pub fn aes256gcm_decrypt_into(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    out: &mut [u8],
) -> Result<(), &'static str> {
    if out.len() != ciphertext.len() {
        return Err("output size mismatch");
    }

    let aes = Aes256::new(key);

    let h = aes.encrypt_block([0u8; 16]);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let s = ghash(&h, aad, ciphertext);
    let e_j0 = aes.encrypt_block(j0);

    let mut expected = [0u8; 16];
    for i in 0..16 {
        expected[i] = e_j0[i] ^ s[i];
    }
    if !ct_eq(&expected, tag) {
        return Err("gcm auth failed");
    }

    let mut ctr = j0;
    inc32(&mut ctr);

    for (i, chunk) in ciphertext.chunks(16).enumerate() {
        let ks = aes.encrypt_block(ctr);
        for j in 0..chunk.len() {
            out[i * 16 + j] = chunk[j] ^ ks[j];
        }
        inc32(&mut ctr);
    }

    Ok(())
}

// --------------------
// Encrypt (heap, ok for test/tools)
// --------------------

pub fn aes256gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let aes = Aes256::new(key);

    let h = aes.encrypt_block([0u8; 16]);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut ctr = j0;
    inc32(&mut ctr);

    let mut ct = vec![0u8; plaintext.len()];
    for (i, chunk) in plaintext.chunks(16).enumerate() {
        let ks = aes.encrypt_block(ctr);
        for j in 0..chunk.len() {
            ct[i * 16 + j] = chunk[j] ^ ks[j];
        }
        inc32(&mut ctr);
    }

    let s = ghash(&h, aad, &ct);
    let e_j0 = aes.encrypt_block(j0);

    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = e_j0[i] ^ s[i];
    }

    (ct, tag)
}

// --------------------
// GHASH
// --------------------

fn ghash(h: &[u8; 16], aad: &[u8], c: &[u8]) -> [u8; 16] {
    let h = u128::from_be_bytes(*h);
    let mut y: u128 = 0;

    for b in aad.chunks(16) {
        y ^= u128::from_be_bytes(pad16(b));
        y = gf_mul(y, h);
    }
    for b in c.chunks(16) {
        y ^= u128::from_be_bytes(pad16(b));
        y = gf_mul(y, h);
    }

    let a_bits = (aad.len() as u64) * 8;
    let c_bits = (c.len() as u64) * 8;
    let mut len = [0u8; 16];
    len[..8].copy_from_slice(&a_bits.to_be_bytes());
    len[8..].copy_from_slice(&c_bits.to_be_bytes());

    y ^= u128::from_be_bytes(len);
    y = gf_mul(y, h);

    y.to_be_bytes()
}

fn gf_mul(mut x: u128, mut y: u128) -> u128 {
    let r = 0xe1000000000000000000000000000000u128;
    let mut z = 0u128;

    for _ in 0..128 {
        if (y & (1 << 127)) != 0 {
            z ^= x;
        }
        let lsb = x & 1 != 0;
        x >>= 1;
        if lsb {
            x ^= r;
        }
        y <<= 1;
    }
    z
}

// --------------------
// AES-256 block cipher
// --------------------

struct Aes256 {
    rk: [u32; 60],
}

impl Aes256 {
    fn new(key: &[u8; 32]) -> Self {
        Self { rk: key_expand(key) }
    }

    fn encrypt_block(&self, mut s: [u8; 16]) -> [u8; 16] {
        add_round_key(&mut s, &self.rk[0..4]);
        for r in 1..14 {
            sub_bytes(&mut s);
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_round_key(&mut s, &self.rk[r * 4..r * 4 + 4]);
        }
        sub_bytes(&mut s);
        shift_rows(&mut s);
        add_round_key(&mut s, &self.rk[56..60]);
        s
    }
}

// --------------------
// AES helpers
// --------------------

fn inc32(b: &mut [u8; 16]) {
    let mut v = u32::from_be_bytes(b[12..16].try_into().unwrap());
    v = v.wrapping_add(1);
    b[12..16].copy_from_slice(&v.to_be_bytes());
}

fn pad16(b: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..b.len()].copy_from_slice(b);
    out
}

fn ct_eq(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut r = 0u8;
    for i in 0..16 {
        r |= a[i] ^ b[i];
    }
    r == 0
}

// --------------------
// AES primitives
// --------------------

fn add_round_key(s: &mut [u8; 16], rk: &[u32]) {
    for c in 0..4 {
        let w = rk[c].to_be_bytes();
        for r in 0..4 {
            s[4 * c + r] ^= w[r];
        }
    }
}

fn sub_bytes(s: &mut [u8; 16]) {
    for b in s.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    s[1]  = t[5];  s[5]  = t[9];  s[9]  = t[13]; s[13] = t[1];
    s[2]  = t[10]; s[6]  = t[14]; s[10] = t[2];  s[14] = t[6];
    s[3]  = t[15]; s[7]  = t[3];  s[11] = t[7];  s[15] = t[11];
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = 4 * c;
        let a = s[i];
        let b = s[i + 1];
        let c2 = s[i + 2];
        let d = s[i + 3];
        s[i]     = mul2(a) ^ mul3(b) ^ c2 ^ d;
        s[i + 1] = a ^ mul2(b) ^ mul3(c2) ^ d;
        s[i + 2] = a ^ b ^ mul2(c2) ^ mul3(d);
        s[i + 3] = mul3(a) ^ b ^ c2 ^ mul2(d);
    }
}

fn mul2(x: u8) -> u8 {
    let r = x << 1;
    if x & 0x80 != 0 { r ^ 0x1b } else { r }
}
fn mul3(x: u8) -> u8 { mul2(x) ^ x }

// --------------------
// Key expansion
// --------------------

fn key_expand(key: &[u8; 32]) -> [u32; 60] {
    let mut w = [0u32; 60];
    for i in 0..8 {
        w[i] = u32::from_be_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
    }
    let mut rcon = 0;
    for i in 8..60 {
        let mut t = w[i - 1];
        if i % 8 == 0 {
            t = sub_word(rot_word(t)) ^ ((RCON[rcon] as u32) << 24);
            rcon += 1;
        } else if i % 8 == 4 {
            t = sub_word(t);
        }
        w[i] = w[i - 8] ^ t;
    }
    w
}

fn rot_word(x: u32) -> u32 { x.rotate_left(8) }
fn sub_word(x: u32) -> u32 {
    let b = x.to_be_bytes();
    u32::from_be_bytes([
        SBOX[b[0] as usize],
        SBOX[b[1] as usize],
        SBOX[b[2] as usize],
        SBOX[b[3] as usize],
    ])
}

// --------------------
// Tables (FIPS-197)
// --------------------

const RCON: [u8; 10] = [1,2,4,8,16,32,64,128,27,54];

const SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];
