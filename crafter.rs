#![no_std]

use crate::{mask, TlsCryptoCtx};
use crate::aes::aes256gcm_encrypt_into;

// =======================================================
// ===============================
// TCP/IP CRAFTER
// ===============================

pub struct Ipv4TcpParams {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub ttl: u8,
    pub window: u16,
    pub identification: u16,
    pub dont_fragment: bool,
}

#[inline(always)]
fn fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn checksum_ipv4(h: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i < h.len() {
        let w = if i == mask::IP_OFF_HDR_CSUM {
            0
        } else {
            u16::from_be_bytes([h[i], h[i + 1]])
        };
        sum += w as u32;
        i += 2;
    }
    fold(sum)
}

fn checksum_tcp(src: u32, dst: u32, seg: &[u8]) -> u16 {
    let mut sum = 0u32;

    for w in src.to_be_bytes().chunks(2) {
        sum += u16::from_be_bytes([w[0], w[1]]) as u32;
    }
    for w in dst.to_be_bytes().chunks(2) {
        sum += u16::from_be_bytes([w[0], w[1]]) as u32;
    }

    sum += mask::IPPROTO_TCP_ALLOWED as u32;
    sum += seg.len() as u32;

    let mut i = 0;
    while i + 1 < seg.len() {
        let w = if i == mask::TCP_OFF_CSUM {
            0
        } else {
            u16::from_be_bytes([seg[i], seg[i + 1]])
        };
        sum += w as u32;
        i += 2;
    }
    if i < seg.len() {
        sum += (seg[i] as u32) << 8;
    }

    fold(sum)
}

pub fn craft_ipv4_tcp(
    out: &mut [u8],
    p: &Ipv4TcpParams,
    seq: u32,
    ack: u32,
    flags: u16,
    payload: &[u8],
) -> Result<usize, ()> {
    let ip_h = mask::IPV4_MIN_HEADER_LEN;
    let tcp_h = mask::TCP_MIN_HEADER_LEN;
    let total = ip_h + tcp_h + payload.len();
    if out.len() < total {
        return Err(());
    }

    out[..total].fill(0);

    // IPv4
    out[0] = (4 << 4) | 5;
    out[mask::IP_OFF_TTL] = p.ttl;
    out[mask::IP_OFF_PROTOCOL] = mask::IPPROTO_TCP_ALLOWED;
    out[mask::IP_OFF_TOTAL_LEN..mask::IP_OFF_TOTAL_LEN + 2]
        .copy_from_slice(&(total as u16).to_be_bytes());
    out[mask::IP_OFF_ID..mask::IP_OFF_ID + 2]
        .copy_from_slice(&p.identification.to_be_bytes());
    out[mask::IP_OFF_SRC..mask::IP_OFF_SRC + 4]
        .copy_from_slice(&p.src_ip.to_be_bytes());
    out[mask::IP_OFF_DST..mask::IP_OFF_DST + 4]
        .copy_from_slice(&p.dst_ip.to_be_bytes());

    let ip_ck = checksum_ipv4(&out[..ip_h]);
    out[mask::IP_OFF_HDR_CSUM..mask::IP_OFF_HDR_CSUM + 2]
        .copy_from_slice(&ip_ck.to_be_bytes());

    // TCP
    let t = ip_h;
    out[t + 0..t + 2].copy_from_slice(&p.src_port.to_be_bytes());
    out[t + 2..t + 4].copy_from_slice(&p.dst_port.to_be_bytes());
    out[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
    out[t + 8..t + 12].copy_from_slice(&ack.to_be_bytes());
    out[t + 12..t + 14]
        .copy_from_slice(&(((5u16) << 12) | flags).to_be_bytes());
    out[t + 14..t + 16].copy_from_slice(&p.window.to_be_bytes());

    out[ip_h + tcp_h..total].copy_from_slice(payload);

    let tcp_ck = checksum_tcp(p.src_ip, p.dst_ip, &out[ip_h..total]);
    out[t + mask::TCP_OFF_CSUM..t + mask::TCP_OFF_CSUM + 2]
        .copy_from_slice(&tcp_ck.to_be_bytes());

    Ok(total)
}

// =======================================================
// ===============================
// TLS RECORD CRAFTER
// ===============================

const TLS_HDR: usize = 5;
const TLS_CT_HANDSHAKE: u8 = 22;
const TLS_CT_APPDATA: u8 = 23;

pub enum TlsTxMode {
    Handshake,
    Application,
}

pub fn craft_tls_record(
    out: &mut [u8],
    mode: TlsTxMode,
    crypto: &mut TlsCryptoCtx,
    plaintext: &[u8],
) -> Result<usize, ()> {
    out[1] = 0x03;
    out[2] = 0x03;

    match mode {
        TlsTxMode::Handshake => {
            out[0] = TLS_CT_HANDSHAKE;
            out[3..5].copy_from_slice(&(plaintext.len() as u16).to_be_bytes());
            out[TLS_HDR..TLS_HDR + plaintext.len()]
                .copy_from_slice(plaintext);
            Ok(TLS_HDR + plaintext.len())
        }

        TlsTxMode::Application => {
            let keys = crypto.app_keys.ok_or(())?;
            out[0] = TLS_CT_APPDATA;

            let aad = &out[..TLS_HDR];
            let mut nonce = keys.iv;
            let s = crypto.app_seq.to_be_bytes();
            for i in 0..8 {
                nonce[12 - 8 + i] ^= s[i];
            }

            let mut tag = [0u8; 16];
            let clen = aes256gcm_encrypt_into(
                &keys.key,
                &nonce,
                aad,
                plaintext,
                &mut out[TLS_HDR..],
                &mut tag,
            ).map_err(|_| ())?;

            crypto.app_seq += 1;

            out[TLS_HDR + clen..TLS_HDR + clen + 16].copy_from_slice(&tag);
            let total = clen + 16;
            out[3..5].copy_from_slice(&(total as u16).to_be_bytes());

            Ok(TLS_HDR + total)
        }
    }
}
