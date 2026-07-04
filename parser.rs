#![allow(dead_code)]
#![allow(clippy::needless_range_loop)]

use core::cmp::min;

use crate::mask;

// =======================================================
// ===============================
// Output struct (TCP)
// ===============================
#[derive(Debug, Clone, Copy)]
#[derive(Debug, Clone, Copy)]
pub struct ParsedTcpPacket {
    /* ================= IPv4 ================= */

    pub ip_version: u8,          // da vihl
    pub ip_ihl_words: u8,         // da vihl
    pub ip_header_len: usize,     // ihl_words * 4

    pub ip_tos: u8,
    pub ip_total_len: usize,

    pub ip_identification: u16,

    pub ip_flags: u16,            // flags (R, DF, MF)
    pub ip_frag_offset: u16,

    pub ip_ttl: u8,
    pub ip_protocol: u8,

    pub ip_checksum: u16,
    pub ip_checksum_ok: bool,

    pub src_ip: u32,
    pub dst_ip: u32,

    /* ================= TCP ================= */

    pub src_port: u16,
    pub dst_port: u16,

    pub seq: u32,
    pub ack: u32,

    pub tcp_data_offset_words: u8,
    pub tcp_header_len: usize,

    pub tcp_reserved: u16,
    pub tcp_flags: u16,

    pub tcp_window: u16,
    pub tcp_checksum: u16,
    pub tcp_checksum_ok: bool,

    pub tcp_urg_ptr: u16,

    /* ================= PAYLOAD ================= */

    pub payload_off: usize,
    pub payload_len: usize,
}

// =======================================================
// ===============================
// TLS structs (rich + stateful)
// ===============================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsState {
    Start,
    Handshake,
    Application, // keys set + can decrypt app data
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsEvent {
    None,

    // record-level
    RecordParsed,

    // handshake-level (TLS Handshake message types)
    ClientHello,
    ServerHello,
    HelloRetryRequest,
    EncryptedExtensions,
    Certificate,
    CertificateVerify,
    Finished,
    NewSessionTicket,

    // app-data flow
    KeysMissingForAppData,
    AppDataDecrypted,
    AppDataDecryptFailed,

    // other record types
    Alert,
    CcsCompat,

    // errors
    Dropped,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsActionDecision {
    /// Parse-only: accept record, no decrypt/crypto.
    ParseOnly,
    /// Decrypt ApplicationData if possible (keys present).
    DecryptAppData,
    /// Encrypt path (non implementata qui, ma il main può usarla).
    EncryptAppData,
}

#[derive(Debug, Clone, Copy)]
pub struct TlsAeadKeys {
    pub key: [u8; 32],
    pub iv: [u8; 12],
}

#[derive(Debug, Clone, Copy)]
pub struct TlsCryptoCtx {
    pub app_keys: Option<TlsAeadKeys>,
    pub app_seq: u64, // TLS 1.3 seq number for nonce
}

impl TlsCryptoCtx {
    pub const fn new() -> Self {
        Self { app_keys: None, app_seq: 0 }
    }
    pub fn set_app_keys(&mut self, key: [u8; 32], iv: [u8; 12]) {
        self.app_keys = Some(TlsAeadKeys { key, iv });
        self.app_seq = 0;
    }
    pub fn clear(&mut self) {
        self.app_keys = None;
        self.app_seq = 0;
    }
}

#[derive(Debug, Clone, Copy)]
#[derive(Debug, Clone, Copy)]
pub struct TlsParseReport {
    /* ================= STATE ================= */

    pub state: TlsState,
    pub decision: TlsActionDecision,
    pub last_event: TlsEvent,

    /* ================= RECORD COUNTERS ================= */

    pub records_total: u32,
    pub records_handshake: u32, /* tls spezza i pacchetti sempre coppie header + record */
    pub records_appdata: u32,
    pub records_alert: u32,
    pub records_ccs: u32,

    /* ================= LAST RECORD HEADER ================= */

    pub last_record_ct: u8,
    pub last_record_version: u16,
    pub last_record_len: usize,

    /* ================= HANDSHAKE (flat info) ================= */

    pub last_handshake_seen: bool,

    /* ================= ALERT ================= */

    pub last_alert_level: Option<u8>,
    pub last_alert_desc: Option<u8>,

    /* ================= APPLICATION DATA ================= */

    pub last_record_encrypted: bool,
    pub last_decrypt_attempted: bool,
    pub last_decrypt_ok: bool,

    pub last_inner_type: Option<u8>,
    pub last_plain_len: usize,

    /* ================= CRYPTO METADATA ================= */

    pub last_seq: Option<u64>,
    pub last_nonce: Option<[u8; 12]>,
}

impl TlsParseReport {
    pub const fn new() -> Self {
        Self {
            state: TlsState::Start,
            decision: TlsActionDecision::ParseOnly,
            last_event: TlsEvent::None,

            records_total: 0,
            records_handshake: 0,
            records_appdata: 0,
            records_alert: 0,
            records_ccs: 0,

            last_record_ct: 0,
            last_record_version: 0,
            last_record_len: 0,

            last_handshake_seen: false,

            last_alert_level: None,
            last_alert_desc: None,

            last_record_encrypted: false,
            last_decrypt_attempted: false,
            last_decrypt_ok: false,

            last_inner_type: None,
            last_plain_len: 0,

            last_seq: None,
            last_nonce: None,
        }
    }
}

// =======================================================
// ===============================
// TLS record constants
// ===============================

const TLS_HDR_LEN: usize = 5;
const TLS_MAX_RECORD: usize = 16384;

const TLS_CT_CCS: u8 = 20;
const TLS_CT_ALERT: u8 = 21;
const TLS_CT_HANDSHAKE: u8 = 22;
const TLS_CT_APPDATA: u8 = 23;

const TLS_LEGACY_VERSION_12: u16 = 0x0303; // TLS 1.3 legacy record version

// TLS InnerPlaintext padding byte
const TLS_INNER_PAD: u8 = 0x00;

// =======================================================
// ===============================
// Small helpers (no alloc)
// ===============================
#[inline(always)]
fn read_u8(packet: &[u8], cursor: &mut usize) -> Result<u8, String> {
    if *cursor >= packet.len() {
        return Err("truncated packet (read_u8)".into());
    }
    let v = packet[*cursor];
    *cursor += 1;
    Ok(v)
}

#[inline(always)]
fn read_be_u16(packet: &[u8], cursor: &mut usize) -> Result<u16, String> {
    if *cursor + 2 > packet.len() {
        return Err("truncated packet (read_u16)".into());
    }
    let v = u16::from_be_bytes([packet[*cursor], packet[*cursor + 1]]);
    *cursor += 2;
    Ok(v)
}

#[inline(always)]
fn read_be_u32(packet: &[u8], cursor: &mut usize) -> Result<u32, String> {
    if *cursor + 4 > packet.len() {
        return Err("truncated packet (read_u32)".into());
    }
    let v = u32::from_be_bytes([
        packet[*cursor],
        packet[*cursor + 1],
        packet[*cursor + 2],
        packet[*cursor + 3],
    ]);
    *cursor += 4;
    Ok(v)
}

// =======================================================
// ===============================
// Checksums (no alloc)
// ===============================
#[inline(always)]
fn fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn checksum16_ipv4_header(packet: &[u8], ip_header_len: usize) -> Result<u16, String> {
    if ip_header_len < mask::IPV4_MIN_HEADER_LEN || ip_header_len > packet.len() {
        return Err("invalid ip_header_len for checksum".into());
    }

    // Compute checksum over IPv4 header with checksum field treated as zero.
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i < ip_header_len {
        let w = if i == mask::IP_OFF_HDR_CSUM {
            0u16
        } else {
            if i + 1 >= ip_header_len {
                (packet[i] as u16) << 8
            } else {
                u16::from_be_bytes([packet[i], packet[i + 1]])
            }
        };
        sum += w as u32;
        i += 2;
    }
    Ok(fold(sum))
}

fn tcp_checksum(src_ip: u32, dst_ip: u32, proto: u8, tcp_segment: &[u8]) -> u16 {
    // Pseudo header + TCP segment; no alloc: sum incrementale.
    let mut sum: u32 = 0;

    for w in src_ip.to_be_bytes().chunks(2) {
        sum += u16::from_be_bytes([w[0], w[1]]) as u32;
    }
    for w in dst_ip.to_be_bytes().chunks(2) {
        sum += u16::from_be_bytes([w[0], w[1]]) as u32;
    }

    // zero + proto, plus length
    sum += proto as u32;
    sum += (tcp_segment.len() as u16) as u32;

    let mut i = 0usize;
    while i + 1 < tcp_segment.len() {
        let off = i;
        let w = if off == mask::TCP_OFF_CSUM {
            0u16
        } else {
            u16::from_be_bytes([tcp_segment[i], tcp_segment[i + 1]])
        };
        sum += w as u32;
        i += 2;
    }
    if i < tcp_segment.len() {
        sum += (tcp_segment[i] as u32) << 8;
    }

    fold(sum)
}

// =======================================================
// ===============================
// Options parsing (fail-safe, whitelist) + padding
// (QUESTA È LA LOGICA CHE HAI CHIESTO DI INTEGRARE)
// =======================================================

fn parse_ipv4_options(packet: &[u8], cursor: &mut usize, ip_header_len: usize) -> Result<(), String> {
    let fixed_end = mask::IPV4_MIN_HEADER_LEN;
    if ip_header_len <= fixed_end {
        return Ok(());
    }

    let options_end = ip_header_len;
    if options_end > packet.len() {
        return Err("truncated ipv4 options".into());
    }

    // cursor is currently at the end of fixed header (20 bytes)
    while *cursor < options_end {
        let kind = packet[*cursor];
        if kind == mask::IP_OPT_EOL {
            *cursor += 1;
            // rest is padding
            break;
        }
        if kind == mask::IP_OPT_NOP {
            *cursor += 1;
            continue;
        }

        // kind + len + data...
        if *cursor + 2 > options_end {
            return Err("truncated ipv4 option (no length)".into());
        }
        let len = packet[*cursor + 1] as usize;
        if len < 2 {
            return Err("invalid ipv4 option length (<2)".into());
        }
        if *cursor + len > options_end {
            return Err("ipv4 option overruns header".into());
        }
        *cursor += len;
    }

    if *cursor > ip_header_len {
        return Err("ipv4 options cursor overrun".into());
    }
    Ok(())
}

fn parse_tcp_options(packet: &[u8], cursor: &mut usize, tcp_header_len: usize, tcp_start: usize) -> Result<(), String> {
    let tcp_end = tcp_start + tcp_header_len;

    if tcp_end > packet.len() {
        return Err("truncated tcp header/options".into());
    }

    if tcp_header_len <= mask::TCP_MIN_HEADER_LEN {
        return Ok(());
    }

    while *cursor < tcp_end {
        let kind = packet[*cursor];

        // strict whitelist: unknown -> error
        if !mask::tcp_option_kind_allowed(kind) {
            return Err("unknown/disallowed tcp option kind".into());
        }

        if kind == mask::TCP_OPT_EOL {
            *cursor += 1;
            break;
        }
        if kind == mask::TCP_OPT_NOP {
            *cursor += 1;
            continue;
        }

        // multi-byte option: kind + length + data
        if *cursor + 2 > tcp_end {
            return Err("truncated tcp option (no length)".into());
        }
        let len = packet[*cursor + 1] as usize;
        if len < 2 {
            return Err("invalid tcp option length (<2)".into());
        }
        if *cursor + len > tcp_end {
            return Err("tcp option overruns header".into());
        }

        // stricter validation for well-known options lengths
        match kind {
            mask::TCP_OPT_MSS if len != 4 => return Err("bad MSS option length".into()),
            mask::TCP_OPT_WINDOW_SCALE if len != 3 => return Err("bad WS option length".into()),
            mask::TCP_OPT_SACK_PERMITTED if len != 2 => return Err("bad SACK_PERM length".into()),
            mask::TCP_OPT_TIMESTAMP if len != 10 => return Err("bad TS option length".into()),
            _ => {}
        }

        *cursor += len;
    }

    if *cursor > tcp_end {
        return Err("tcp options cursor overrun".into());
    }
    Ok(())
}

// =======================================================
// ===============================
// Public API: TCP parse_packet (IDENTICO COME STRUTTURA)
// + options+padding via cursor (già integrato)
// ===============================
pub fn parse_packet(packet: &[u8]) -> Result<ParsedTcpPacket, String> {
    if packet.len() < mask::IPV4_MIN_HEADER_LEN {
        return Err("packet too small for ipv4".into());
    }

    let mut cursor = 0usize;

    // IPv4 fixed header
    let vihl = read_u8(packet, &mut cursor)?;
    let version = (vihl & mask::IP_MASK_VERSION) >> 4;
    let ihl_words = (vihl & mask::IP_MASK_IHL) as u8;

    if version != mask::IPV4_VERSION_ALLOWED {
        return Err("ipv4.version not allowed".into());
    }
    if ihl_words < mask::IPV4_IHL_MIN_WORDS || ihl_words > mask::IPV4_IHL_MAX_WORDS {
        return Err("ipv4.ihl out of range".into());
    }

    let ip_header_len = (ihl_words as usize) * 4;
    if ip_header_len < mask::IPV4_MIN_HEADER_LEN {
        return Err("ipv4 header len < 20".into());
    }
    if ip_header_len > packet.len() {
        return Err("truncated ipv4 header".into());
    }

    let _tos = read_u8(packet, &mut cursor)?;
    let total_len = read_be_u16(packet, &mut cursor)? as usize;

    if total_len < mask::IPV4_TOTAL_LEN_MIN as usize || total_len > mask::IPV4_TOTAL_LEN_MAX as usize {
        return Err("ipv4.total_length out of bounds".into());
    }
    if total_len > packet.len() {
        return Err("truncated ipv4 packet (total_len > captured len)".into());
    }
    if total_len < ip_header_len {
        return Err("ipv4.total_length smaller than header".into());
    }

    let _ident = read_be_u16(packet, &mut cursor)?;
    let flags_frag = read_be_u16(packet, &mut cursor)?;

    // validate fragmentation policy
    let flags = (flags_frag & mask::IP_MASK_FLAGS) >> 13;
    let frag_off = flags_frag & mask::IP_MASK_FRAG_OFFSET;

    if (flags & (mask::IP_FLAG_R as u16)) != 0 {
        return Err("ipv4 reserved flag set".into());
    }

    if !mask::IPV4_ALLOW_FRAGMENTATION {
        if (flags & (mask::IP_FLAG_MF as u16)) != 0 || frag_off != 0 {
            return Err("ipv4 fragmentation not allowed".into());
        }
    }

    let ttl = read_u8(packet, &mut cursor)?;
    if ttl < mask::IPV4_TTL_MIN || ttl > mask::IPV4_TTL_MAX {
        return Err("ipv4.ttl out of range".into());
    }

    let proto = read_u8(packet, &mut cursor)?;
    if proto != mask::IPPROTO_TCP_ALLOWED {
        return Err("ipv4.protocol not allowed (only TCP)".into());
    }

    let ip_ck = read_be_u16(packet, &mut cursor)?;

    let src_ip = read_be_u32(packet, &mut cursor)?;
    let dst_ip = read_be_u32(packet, &mut cursor)?;

    // IPv4 options + padding
    if cursor != mask::IPV4_MIN_HEADER_LEN {
        return Err("ipv4 cursor misaligned before options".into());
    }
    parse_ipv4_options(packet, &mut cursor, ip_header_len)?;
    if cursor > ip_header_len {
        return Err("ipv4 cursor beyond header".into());
    }
    // skip padding to end of IP header
    cursor = ip_header_len;

    // IPv4 checksum verify
    let computed_ip_ck = checksum16_ipv4_header(packet, ip_header_len)?;
    if computed_ip_ck != ip_ck {
        return Err("ipv4 checksum invalid".into());
    }

    // TCP header
    let tcp_start = cursor;

    if tcp_start + mask::TCP_MIN_HEADER_LEN > total_len {
        return Err("truncated tcp header".into());
    }

    let src_port = read_be_u16(packet, &mut cursor)?;
    let dst_port = read_be_u16(packet, &mut cursor)?;
    let seq = read_be_u32(packet, &mut cursor)?;
    let ack = read_be_u32(packet, &mut cursor)?;

    let doff_res_flags = read_be_u16(packet, &mut cursor)?;
    let doff_words = ((doff_res_flags & mask::TCP_MASK_DATA_OFFSET) >> 12) as u8;
    let reserved = (doff_res_flags & mask::TCP_MASK_RESERVED) >> 9;
    let flags = doff_res_flags & mask::TCP_MASK_FLAGS;

    if doff_words < mask::TCP_DOFF_MIN_WORDS || doff_words > mask::TCP_DOFF_MAX_WORDS {
        return Err("tcp data_offset out of range".into());
    }
    if reserved != mask::TCP_RESERVED_ALLOWED {
        return Err("tcp reserved bits not zero".into());
    }
    if (flags & !mask::TCP_ALLOWED_FLAGS) != 0 {
        return Err("tcp flags contain disallowed bits".into());
    }

    let tcp_header_len = (doff_words as usize) * 4;
    if tcp_start + tcp_header_len > total_len {
        return Err("tcp header length overruns total_len".into());
    }

    let _window = read_be_u16(packet, &mut cursor)?;
    let tcp_ck = read_be_u16(packet, &mut cursor)?;
    let _urg_ptr = read_be_u16(packet, &mut cursor)?;

    // TCP options + padding
    if cursor != tcp_start + mask::TCP_MIN_HEADER_LEN {
        return Err("tcp cursor misaligned before options".into());
    }
    parse_tcp_options(packet, &mut cursor, tcp_header_len, tcp_start)?;
    if cursor > tcp_start + tcp_header_len {
        return Err("tcp options cursor beyond header".into());
    }
    // skip padding to end of TCP header
    cursor = tcp_start + tcp_header_len;

    // Payload
    let payload_off = cursor;
    let payload_len = total_len - payload_off;

    // TCP checksum verify
    let tcp_seg = &packet[tcp_start..total_len];
    let computed_tcp_ck = tcp_checksum(src_ip, dst_ip, proto, tcp_seg);
    if computed_tcp_ck != tcp_ck {
        return Err("tcp checksum invalid".into());
    }

    Ok(ParsedTcpPacket {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        ip_header_len,
        tcp_header_len,
        total_len,
        payload_off,
        payload_len,
    })
}

// =======================================================
// ===============================
// TLS stream buffer: 2-buffer logic
// - stream_buf: concatenazione TCP payload (bytes raw TLS record stream)
// - rec_buf: buffer temporaneo record (utile per debug/gestione record intero)
// =======================================================

pub struct TlsStreamCtx<const STREAM_CAP: usize, const REC_CAP: usize> {
    pub state: TlsState,

    // decision control: il main può impostare cosa vuole fare adesso
    pub decision: TlsActionDecision,

    // raw TLS stream (TCP payload concatenati)
    stream: [u8; STREAM_CAP],
    stream_len: usize,
    stream_cursor: usize,

    // last record buffer (copia del record completo: header+payload)
    rec: [u8; REC_CAP],
    rec_len: usize,

    // report
    pub report: TlsParseReport,
}

impl<const STREAM_CAP: usize, const REC_CAP: usize> TlsStreamCtx<STREAM_CAP, REC_CAP> {
    pub const fn new() -> Self {
        Self {
            state: TlsState::Start,
            decision: TlsActionDecision::ParseOnly,
            stream: [0u8; STREAM_CAP],
            stream_len: 0,
            stream_cursor: 0,
            rec: [0u8; REC_CAP],
            rec_len: 0,
            report: TlsParseReport::new(),
        }
    }

    pub fn set_decision(&mut self, d: TlsActionDecision) {
        self.decision = d;
        self.report.decision = d;
    }

    pub fn push_tcp_payload(&mut self, payload: &[u8]) -> Result<(), String> {
        if self.stream_len + payload.len() > STREAM_CAP {
            self.report.last_event = TlsEvent::Dropped;
            return Err("tls stream buffer overflow".into());
        }
        self.stream[self.stream_len..self.stream_len + payload.len()].copy_from_slice(payload);
        self.stream_len += payload.len();
        Ok(())
    }

    fn compact_if_needed(&mut self) {
        // compact solo quando cursor cresce (zero-copy)
        if self.stream_cursor > STREAM_CAP / 2 {
            let remain = self.stream_len - self.stream_cursor;
            self.stream.copy_within(self.stream_cursor..self.stream_len, 0);
            self.stream_len = remain;
            self.stream_cursor = 0;
        }
    }

    #[inline(always)]
    fn parse_record_header_at(&self, off: usize) -> Result<(u8, u16, usize), String> {
        if off + TLS_HDR_LEN > self.stream_len {
            return Err("tls header truncated".into());
        }
        let ct = self.stream[off];
        let ver = u16::from_be_bytes([self.stream[off + 1], self.stream[off + 2]]);
        let len = u16::from_be_bytes([self.stream[off + 3], self.stream[off + 4]]) as usize;

        // whitelist
        if !matches!(ct, TLS_CT_CCS | TLS_CT_ALERT | TLS_CT_HANDSHAKE | TLS_CT_APPDATA) {
            return Err("tls bad content type".into());
        }
        if ver != TLS_LEGACY_VERSION_12 {
            return Err("tls bad legacy version".into());
        }
        if len > TLS_MAX_RECORD {
            return Err("tls record too big".into());
        }
        Ok((ct, ver, len))
    }

    // TLS 1.3 nonce: iv XOR seq (seq BE on last 8 bytes)
    fn make_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
        let mut n = *iv;
        let s = seq.to_be_bytes();
        for i in 0..8 {
            n[12 - 8 + i] ^= s[i];
        }
        n
    }

    fn is_hello_retry_request(handshake: &[u8]) -> bool {
    // handshake = Handshake msg (NOT record): type(1) + len(3) + body...
    // We expect ServerHello type already checked by caller (hs_type == 2).
    // Need: 1 + 3 + 2 + 32 bytes at least
    if handshake.len() < 1 + 3 + 2 + 32 {
        return false;
    }

    let random_off = 1 + 3 + 2; // hs_type + hs_len + legacy_version
    let random = &handshake[random_off..random_off + 32];

    // RFC 8446 HelloRetryRequest "random" value:
    // 44 4F 57 4E 47 52 44 01  (....) etc
    const HRR_RANDOM: [u8; 32] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
        0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
        0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ];

    random == HRR_RANDOM
    
    }


    // TLSInnerPlaintext: content || zeros(pad) || inner_type
    fn inner_split<'a>(dec: &'a [u8]) -> Result<(&'a [u8], u8), String> {
        if dec.is_empty() {
            return Err("tls inner plaintext empty".into());
        }
        let inner_type = dec[dec.len() - 1];
        let mut end = dec.len() - 1;
        while end > 0 && dec[end - 1] == TLS_INNER_PAD {
            end -= 1;
        }
        Ok((&dec[..end], inner_type))
    }

    /// Parse as many complete TLS records as possible.
    /// - `crypto` guida decrypt (se keys presenti).
    /// - `on_appdata_plain` riceve SOLO il content (dopo inner_split) quando decrypt ok.
    pub fn parse_tls_stream(
        &mut self,
        crypto: &mut TlsCryptoCtx,
        on_appdata_plain: &mut dyn FnMut(&[u8]),
    ) -> Result<TlsEvent, String> {
        self.report.state = self.state;
        self.report.decision = self.decision;

        let mut last_event = TlsEvent::None;

        loop {
            let avail = self.stream_len.saturating_sub(self.stream_cursor);
            if avail < TLS_HDR_LEN {
                self.compact_if_needed();
                self.report.last_event = last_event;
                return Ok(last_event);
            }

            let rec_off = self.stream_cursor;
            let (ct, _ver, rlen) = self.parse_record_header_at(rec_off)?;
            let total = TLS_HDR_LEN + rlen;

            if avail < total {
                self.compact_if_needed();
                self.report.last_event = last_event;
                return Ok(last_event);
            }

            // copy record (header+payload) into rec buffer (2nd buffer)
            if total > REC_CAP {
                self.report.last_event = TlsEvent::Dropped;
                return Err("tls record buffer overflow".into());
            }
            self.rec[..total].copy_from_slice(&self.stream[rec_off..rec_off + total]);
            self.rec_len = total;

            self.report.records_total = self.report.records_total.wrapping_add(1);
            self.report.last_record_ct = ct;
            self.report.last_record_len = rlen;
            last_event = TlsEvent::RecordParsed;

            let payload = &self.rec[TLS_HDR_LEN..TLS_HDR_LEN + rlen];

            match ct {
                TLS_CT_HANDSHAKE => {
                    self.report.records_handshake = self.report.records_handshake.wrapping_add(1);
                    self.state = match self.state {
                        TlsState::Start => TlsState::Handshake,
                        s => s,
                    };
                    self.report.state = self.state;
                    last_event = TlsEvent::HandshakeSeen;

                    if payload.len() < 4 {
                        self.report.last_event = TlsEvent::Dropped;
                        return Err("tls handshake too short".into());
                    }

                    let hs_type = payload[0];

                    last_event = match hs_type {
                      1  => TlsEvent::ClientHello,
                      2  => {
                         if is_hello_retry_request(payload) {
                            TlsEvent::HelloRetryRequest
                            } else {
                               TlsEvent::ServerHello
                               }
                            }
                      4  => TlsEvent::NewSessionTicket,
                      8  => TlsEvent::EncryptedExtensions,
                      11 => TlsEvent::Certificate,
                      15 => TlsEvent::CertificateVerify,
                      20 => TlsEvent::Finished,
                      _  => TlsEvent::Dropped,
                      };

                    
                    // NOTA: qui non reassembliamo i messaggi handshake (per scelta),
                    // ma il main può farlo oppure puoi aggiungere HS buffer come prima.
                    // L’importante: decision logic coerente e record boundary ok.

                    // esempio policy: dopo handshake, il main può fare set_app_keys e poi settare state=Application.
                }

                TLS_CT_APPDATA => {
                    self.report.records_appdata = self.report.records_appdata.wrapping_add(1);

                    // Decision gate:
                    // - ParseOnly => non decryptiamo mai
                    // - DecryptAppData => decrypt se keys presenti
                    match self.decision {
                        TlsActionDecision::ParseOnly => {
                            // consumiamo record ma non tocchiamo crypto
                            last_event = TlsEvent::RecordParsed;
                        }
                        TlsActionDecision::EncryptAppData => {
                            // parser non cifra: ma segnala che siamo su appdata record.
                            // il main può usare aes256gcm_encrypt altrove.
                            last_event = TlsEvent::RecordParsed;
                        }
                        TlsActionDecision::DecryptAppData => {
                            let Some(keys) = crypto.app_keys else {
                                last_event = TlsEvent::KeysMissingForAppData;
                                // consumiamo comunque (policy fail-open), oppure puoi fail-closed:
                                // return Err("missing tls app keys".into());
                                break;
                            };

                            if payload.len() < 16 {
                                self.report.last_event = TlsEvent::Dropped;
                                return Err("tls appdata too short (no tag)".into());
                            }

                            let (ctext, tag_bytes) = payload.split_at(payload.len() - 16);
                            let tag: &[u8; 16] = tag_bytes.try_into().map_err(|_| "bad gcm tag len")?;

                            // AAD = record header (5 bytes) dal record copiato
                            let aad = &self.rec[..TLS_HDR_LEN];
                            let nonce = Self::make_nonce(&keys.iv, crypto.app_seq);

                            // decrypt into temp buffer bounded (no alloc)
                            let mut plain = [0u8; TLS_MAX_RECORD];
                            if ctext.len() > TLS_MAX_RECORD {
                                self.report.last_event = TlsEvent::Dropped;
                                return Err("tls plaintext too big".into());
                            }

                            // call AES module
                            crate::aes::aes256gcm_decrypt_into(
                                &keys.key,
                                &nonce,
                                aad,
                                ctext,
                                tag,
                                &mut plain[..ctext.len()],
                            )
                            .map_err(|_| {
                                self.report.last_event = TlsEvent::AppDataDecryptFailed;
                                "tls gcm decrypt failed".to_string()
                            })?;

                            crypto.app_seq = crypto.app_seq.wrapping_add(1);

                            let dec = &plain[..ctext.len()];
                            let (content, inner_type) = Self::inner_split(dec)?;

                            self.report.last_inner_type = Some(inner_type);
                            self.report.last_plain_len = content.len();

                            // update state: se decrypt riuscita, possiamo considerare Application
                            if self.state == TlsState::Handshake {
                                // il main decide quando promuovere; qui è safe metterlo.
                                self.state = TlsState::Application;
                                self.report.state = self.state;
                            }

                            on_appdata_plain(content);
                            last_event = TlsEvent::AppDataDecrypted;
                        }
                    }
                }

                TLS_CT_ALERT => {
                    self.report.records_alert = self.report.records_alert.wrapping_add(1);
                    if payload.len() != 2 {
                        self.report.last_event = TlsEvent::Dropped;
                        return Err("tls bad alert len".into());
                    }
                    self.report.last_alert_level = Some(payload[0]);
                    self.report.last_alert_desc = Some(payload[1]);
                    self.state = TlsState::Closed;
                    self.report.state = self.state;
                    last_event = TlsEvent::Alert;
                }

                TLS_CT_CCS => {
                    self.report.records_ccs = self.report.records_ccs.wrapping_add(1);
                    // TLS1.3 compat: payload should be [0x01]
                    if payload != [0x01] {
                        self.report.last_event = TlsEvent::Dropped;
                        return Err("tls bad ccs payload".into());
                    }
                    last_event = TlsEvent::CcsCompat;
                }

                _ => {}
            }

            // consume record from stream buffer
            self.stream_cursor += total;
            self.compact_if_needed();
        }

        self.report.last_event = last_event;
        Ok(last_event)
    }
}

// =======================================================
// ===============================
// ML-KEM helper hook (stesso criterio: input guida decisione)
// - Il parser NON indovina dove sta ML-KEM dentro TLS.
// - Il main estrae i bytes (ct) e chiama questo helper.
// =======================================================

pub fn mlkem_decaps_shared_secret_32(sk_bytes: &[u8], ct_bytes: &[u8]) -> Result<[u8; 32], String> {
    let sk_len = crate::mlk::SK_BYTES;
    let ct_len = crate::mlk::CT_BYTES;

    if sk_bytes.len() != sk_len || ct_bytes.len() != ct_len {
        return Err("mlkem bad sk/ct size".into());
    }

    let mut buf = vec![0u8; sk_len + ct_len];
    buf[..sk_len].copy_from_slice(sk_bytes);
    buf[sk_len..].copy_from_slice(ct_bytes);

    let (k_opt, _ct_opt) =
        crate::mlk::tls_mlkem_wrapper(crate::mlk::TlsKemAction::Decapsulate, Some(&buf))
            .map_err(|e| format!("mlkem decaps failed: {e}"))?;

    let k = k_opt.ok_or_else(|| "mlkem missing shared secret".to_string())?;
    let k32: [u8; 32] = k.as_slice().try_into().map_err(|_| "mlkem bad shared secret len".to_string())?;
    Ok(k32)
}

// =======================================================
// ===============================
// Entry point combinato (TCP + TLS)
// - input packet guida tutta la pipeline
// - il main guida decisione TLS via ctx.set_decision()
// - il main guida crypto via crypto.set_app_keys()
// =======================================================

#[derive(Debug, Clone, Copy)]
pub struct ParseAllResult {
    pub tcp: ParsedTcpPacket,
    pub tls_event: TlsEvent,
}

pub fn parse_packet_with_tls<const STREAM_CAP: usize, const REC_CAP: usize>(
    packet: &[u8],
    tls: &mut TlsStreamCtx<STREAM_CAP, REC_CAP>,
    crypto: &mut TlsCryptoCtx,
    on_appdata_plain: &mut dyn FnMut(&[u8]),
) -> Result<ParseAllResult, String> {
    let tcp = parse_packet(packet)?;

    if tcp.payload_len > 0 {
        let payload =
            &packet[tcp.payload_off .. tcp.payload_off + tcp.payload_len];

        tls.push_tcp_payload(payload)?;
        let tls_event = tls.parse_tls_stream(crypto, on_appdata_plain)?;

        Ok(ParseAllResult { tcp, tls_event })
    } else {
        Ok(ParseAllResult {
            tcp,
            tls_event: TlsEvent::None,
        })
    }
}
