#![no_std]

// ==================================================
// mask.rs
// ==================================================
//
// Obiettivo:
// - definire SCHEMA + BITMASK + VALORI AMMESSI (whitelist)
// - nessuna logica di parsing qui
// - no_std friendly (embedded-ready)
//
// Nota:
// - Questo file è “specifica” della grammatica IPv4/TCP.
// - Parser e Crafter devono usare questi vincoli per essere fail-safe.
//
// ==================================================

// ===============================
// IPv4 (RFC 791) — fixed header min 20 bytes
// ===============================

pub const IPV4_MIN_HEADER_LEN: usize = 20;
pub const IPV4_IHL_MIN_WORDS: u8 = 5;   // 5 * 4 = 20 bytes
pub const IPV4_IHL_MAX_WORDS: u8 = 15;  // 15 * 4 = 60 bytes

pub const IPV4_VERSION_ALLOWED: u8 = 4;

// Only TCP supported in this project
pub const IPPROTO_TCP_ALLOWED: u8 = 6;

// -------------------------------
// IPv4 byte offsets (fixed part)
// -------------------------------
pub const IP_OFF_VER_IHL: usize   = 0;
pub const IP_OFF_TOS: usize       = 1;
pub const IP_OFF_TOTAL_LEN: usize = 2;  // 2 bytes
pub const IP_OFF_ID: usize        = 4;  // 2 bytes
pub const IP_OFF_FLAGS_FRAG: usize= 6;  // 2 bytes
pub const IP_OFF_TTL: usize       = 8;
pub const IP_OFF_PROTOCOL: usize  = 9;
pub const IP_OFF_HDR_CSUM: usize  = 10; // 2 bytes
pub const IP_OFF_SRC: usize       = 12; // 4 bytes
pub const IP_OFF_DST: usize       = 16; // 4 bytes

// -------------------------------
// IPv4 masks
// -------------------------------
pub const IP_MASK_VERSION: u8 = 0xF0;
pub const IP_MASK_IHL: u8     = 0x0F;

// Flags+Fragment offset (16-bit) masks
pub const IP_MASK_FLAGS: u16       = 0xE000; // bits 13..15
pub const IP_MASK_FRAG_OFFSET: u16 = 0x1FFF; // bits 0..12

// IPv4 flag bits (within the 3-bit flags field)
// flags field bits: [R][DF][MF]
pub const IP_FLAG_R: u16  = 0b100;
pub const IP_FLAG_DF: u16 = 0b010;
pub const IP_FLAG_MF: u16 = 0b001;

// Policy: require R=0 and MF=0 (no fragmentation). DF may be 0/1.
// (Same idea you already used in crafter: set DF, no fragments.)
pub const IPV4_ALLOW_FRAGMENTATION: bool = false;

// IPv4 Total Length bounds
pub const IPV4_TOTAL_LEN_MIN: u16 = IPV4_MIN_HEADER_LEN as u16;
pub const IPV4_TOTAL_LEN_MAX: u16 = 65535;

// TTL bounds (practical)
pub const IPV4_TTL_MIN: u8 = 1;
pub const IPV4_TTL_MAX: u8 = 255;

// -------------------------------
// IPv4 Options
// -------------------------------
// Options parsing uses these well-known single-byte kinds:
pub const IP_OPT_EOL: u8 = 0x00; // End of Options List
pub const IP_OPT_NOP: u8 = 0x01; // No Operation
// For any other kind: must be kind + length + data, length >= 2

// ===============================
// TCP (RFC 793 + options RFC 7323 etc.)
// ===============================

pub const TCP_MIN_HEADER_LEN: usize = 20;

// TCP header offsets (relative to TCP start)
pub const TCP_OFF_SRC_PORT: usize        = 0;  // 2 bytes
pub const TCP_OFF_DST_PORT: usize        = 2;  // 2 bytes
pub const TCP_OFF_SEQ: usize             = 4;  // 4 bytes
pub const TCP_OFF_ACK: usize             = 8;  // 4 bytes
pub const TCP_OFF_DOFF_RES_FLAGS: usize  = 12; // 2 bytes (data offset + flags)
pub const TCP_OFF_WINDOW: usize          = 14; // 2 bytes
pub const TCP_OFF_CSUM: usize            = 16; // 2 bytes
pub const TCP_OFF_URG_PTR: usize         = 18; // 2 bytes

// Masks for 16-bit word at TCP_OFF_DOFF_RES_FLAGS
pub const TCP_MASK_DATA_OFFSET: u16 = 0xF000; // high 4 bits
pub const TCP_MASK_RESERVED: u16    = 0x0E00; // next 3 bits
pub const TCP_MASK_FLAGS: u16       = 0x01FF; // low 9 bits

// Data offset bounds: 5..15 (20..60 bytes)
pub const TCP_DOFF_MIN_WORDS: u8 = 5;
pub const TCP_DOFF_MAX_WORDS: u8 = 15;

// Reserved bits must be 0 (fail-safe)
pub const TCP_RESERVED_ALLOWED: u16 = 0;

// -------------------------------
// TCP flags (9 bits)
// -------------------------------
pub const TCP_FIN: u16 = 0x001;
pub const TCP_SYN: u16 = 0x002;
pub const TCP_RST: u16 = 0x004;
pub const TCP_PSH: u16 = 0x008;
pub const TCP_ACK: u16 = 0x010;
pub const TCP_URG: u16 = 0x020;
pub const TCP_ECE: u16 = 0x040;
pub const TCP_CWR: u16 = 0x080;
// NS flag is not in these 9 bits (it lives elsewhere); ignored here.

pub const TCP_ALLOWED_FLAGS: u16 =
    TCP_FIN | TCP_SYN | TCP_RST | TCP_PSH |
    TCP_ACK | TCP_URG | TCP_ECE | TCP_CWR;

// -------------------------------
// TCP Options
// -------------------------------
// Single-byte kinds:
pub const TCP_OPT_EOL: u8 = 0x00;
pub const TCP_OPT_NOP: u8 = 0x01;

// Common multi-byte kinds we *choose* to accept (whitelist):
pub const TCP_OPT_MSS: u8            = 0x02; // len 4
pub const TCP_OPT_WINDOW_SCALE: u8   = 0x03; // len 3
pub const TCP_OPT_SACK_PERMITTED: u8 = 0x04; // len 2
pub const TCP_OPT_SACK: u8           = 0x05; // len variable >= 2
pub const TCP_OPT_TIMESTAMP: u8      = 0x08; // len 10

// Policy: strict option whitelist for fail-safe parsing
// If you want to allow unknown options later, do it in a controlled way.
#[inline(always)]
pub fn tcp_option_kind_allowed(kind: u8) -> bool {
    matches!(
        kind,
        TCP_OPT_EOL
            | TCP_OPT_NOP
            | TCP_OPT_MSS
            | TCP_OPT_WINDOW_SCALE
            | TCP_OPT_SACK_PERMITTED
            | TCP_OPT_SACK
            | TCP_OPT_TIMESTAMP
    )
}

#[inline(always)]
pub fn ip_option_kind_is_single_byte(kind: u8) -> bool {
    kind == IP_OPT_EOL || kind == IP_OPT_NOP
}

#[inline(always)]
pub fn tcp_option_kind_is_single_byte(kind: u8) -> bool {
    kind == TCP_OPT_EOL || kind == TCP_OPT_NOP
}
