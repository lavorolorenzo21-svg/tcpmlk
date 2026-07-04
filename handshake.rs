//! TLS 1.3 Handshake Messages (no_std, zero-alloc)

use crate::record::*;

// ----------------------------------------------------------------------------
//  Costanti
// ----------------------------------------------------------------------------

pub const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 1;
pub const TLS_HANDSHAKE_SERVER_HELLO: u8 = 2;
pub const TLS_HANDSHAKE_HELLO_RETRY_REQUEST: u8 = 3;
pub const TLS_HANDSHAKE_NEW_SESSION_TICKET: u8 = 4;
pub const TLS_HANDSHAKE_ENCRYPTED_EXTENSIONS: u8 = 8;
pub const TLS_HANDSHAKE_CERTIFICATE: u8 = 11;
pub const TLS_HANDSHAKE_CERTIFICATE_VERIFY: u8 = 15;
pub const TLS_HANDSHAKE_FINISHED: u8 = 20;

pub const TLS_HANDSHAKE_HEADER_LEN: usize = 4;

// ----------------------------------------------------------------------------
//  u24 helper
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct U24 {
    data: [u8; 3],
}

impl U24 {
    pub const fn from_u32(v: u32) -> Self {
        Self {
            data: [
                ((v >> 16) & 0xFF) as u8,
                ((v >> 8) & 0xFF) as u8,
                (v & 0xFF) as u8,
            ]
        }
    }

    pub const fn from_be_bytes(bytes: [u8; 3]) -> Self {
        Self { data: bytes }
    }

    pub const fn to_be_bytes(&self) -> [u8; 3] {
        self.data
    }

    pub const fn to_u32(&self) -> u32 {
        ((self.data[0] as u32) << 16) | ((self.data[1] as u32) << 8) | (self.data[2] as u32)
    }
}

// ----------------------------------------------------------------------------
//  Handshake Header
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeHeader {
    pub msg_type: u8,
    pub length: U24,
}

impl HandshakeHeader {
    pub const fn new(msg_type: u8, length: usize) -> Self {
        Self {
            msg_type,
            length: U24::from_u32(length as u32),
        }
    }

    pub fn serialize(&self, out: &mut [u8]) -> Result<usize, &'static str> {
        if out.len() < TLS_HANDSHAKE_HEADER_LEN {
            return Err("buffer too small");
        }
        out[0] = self.msg_type;
        let len_bytes = self.length.to_be_bytes();
        out[1] = len_bytes[0];
        out[2] = len_bytes[1];
        out[3] = len_bytes[2];
        Ok(TLS_HANDSHAKE_HEADER_LEN)
    }

    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < TLS_HANDSHAKE_HEADER_LEN {
            return Err("truncated handshake header");
        }
        let msg_type = data[0];
        let length = U24::from_be_bytes([data[1], data[2], data[3]]);

        if length.to_u32() as usize > TLS_MAX_RECORD_PAYLOAD {
            return Err("handshake message too large");
        }

        Ok(Self { msg_type, length })
    }

    pub const fn total_len(&self) -> usize {
        TLS_HANDSHAKE_HEADER_LEN + self.length.to_u32() as usize
    }

    pub const fn msg_type_name(&self) -> &'static str {
        match self.msg_type {
            TLS_HANDSHAKE_CLIENT_HELLO => "ClientHello",
            TLS_HANDSHAKE_SERVER_HELLO => "ServerHello",
            TLS_HANDSHAKE_HELLO_RETRY_REQUEST => "HelloRetryRequest",
            TLS_HANDSHAKE_NEW_SESSION_TICKET => "NewSessionTicket",
            TLS_HANDSHAKE_ENCRYPTED_EXTENSIONS => "EncryptedExtensions",
            TLS_HANDSHAKE_CERTIFICATE => "Certificate",
            TLS_HANDSHAKE_CERTIFICATE_VERIFY => "CertificateVerify",
            TLS_HANDSHAKE_FINISHED => "Finished",
            _ => "Unknown",
        }
    }
}

// ----------------------------------------------------------------------------
//  Handshake Builder (zero-alloc)
// ----------------------------------------------------------------------------

pub struct HandshakeBuilder<const MAX_BODY: usize> {
    header: HandshakeHeader,
    body: [u8; MAX_BODY],
    body_len: usize,
}

impl<const MAX_BODY: usize> HandshakeBuilder<MAX_BODY> {
    pub const fn new() -> Self {
        Self {
            header: HandshakeHeader::new(0, 0),
            body: [0u8; MAX_BODY],
            body_len: 0,
        }
    }

    pub fn msg_type(&mut self, msg_type: u8) -> &mut Self {
        self.header.msg_type = msg_type;
        self
    }

    pub fn body(&mut self, body: &[u8]) -> Result<&mut Self, &'static str> {
        if body.len() > MAX_BODY {
            return Err("body too large");
        }
        self.body[..body.len()].copy_from_slice(body);
        self.body_len = body.len();
        self.header.length = U24::from_u32(body.len() as u32);
        Ok(self)
    }

    pub fn build(&self, out: &mut [u8]) -> Result<usize, &'static str> {
        let total = TLS_HANDSHAKE_HEADER_LEN + self.body_len;
        if out.len() < total {
            return Err("buffer too small");
        }

        self.header.serialize(out)?;
        out[TLS_HANDSHAKE_HEADER_LEN..total].copy_from_slice(&self.body[..self.body_len]);

        Ok(total)
    }

    pub const fn total_len(&self) -> usize {
        TLS_HANDSHAKE_HEADER_LEN + self.body_len
    }
}

// ----------------------------------------------------------------------------
//  ClientHello (zero-alloc)
// ----------------------------------------------------------------------------

pub const CLIENT_HELLO_MAX_CIPHER_SUITES: usize = 16;
pub const CLIENT_HELLO_MAX_EXTENSIONS: usize = 256;

pub struct ClientHello {
    pub version: u16,
    pub random: [u8; 32],
    pub session_id: [u8; 32],
    pub session_id_len: usize,
    pub cipher_suites: [u16; CLIENT_HELLO_MAX_CIPHER_SUITES],
    pub cipher_suites_len: usize,
    pub compression_methods: [u8; 2],
    pub compression_methods_len: usize,
    pub extensions: [u8; CLIENT_HELLO_MAX_EXTENSIONS],
    pub extensions_len: usize,
}

impl ClientHello {
    pub const fn new() -> Self {
        Self {
            version: TLS_LEGACY_VERSION_1_2,
            random: [0u8; 32],
            session_id: [0u8; 32],
            session_id_len: 0,
            cipher_suites: [0u16; CLIENT_HELLO_MAX_CIPHER_SUITES],
            cipher_suites_len: 0,
            compression_methods: [0x00; 2],
            compression_methods_len: 1,
            extensions: [0u8; CLIENT_HELLO_MAX_EXTENSIONS],
            extensions_len: 0,
        }
    }

    pub fn serialize(&self, out: &mut [u8]) -> Result<usize, &'static str> {
        let mut pos = 0;

        // version (2)
        if pos + 2 > out.len() { return Err("buffer too small"); }
        out[pos..pos+2].copy_from_slice(&self.version.to_be_bytes());
        pos += 2;

        // random (32)
        if pos + 32 > out.len() { return Err("buffer too small"); }
        out[pos..pos+32].copy_from_slice(&self.random);
        pos += 32;

        // session_id length + data
        if pos + 1 > out.len() { return Err("buffer too small"); }
        out[pos] = self.session_id_len as u8;
        pos += 1;
        if pos + self.session_id_len > out.len() { return Err("buffer too small"); }
        out[pos..pos+self.session_id_len].copy_from_slice(&self.session_id[..self.session_id_len]);
        pos += self.session_id_len;

        // cipher_suites length + data
        let cs_len = self.cipher_suites_len * 2;
        if pos + 2 > out.len() { return Err("buffer too small"); }
        out[pos..pos+2].copy_from_slice(&(cs_len as u16).to_be_bytes());
        pos += 2;
        for i in 0..self.cipher_suites_len {
            if pos + 2 > out.len() { return Err("buffer too small"); }
            out[pos..pos+2].copy_from_slice(&self.cipher_suites[i].to_be_bytes());
            pos += 2;
        }

        // compression_methods length + data
        if pos + 1 > out.len() { return Err("buffer too small"); }
        out[pos] = self.compression_methods_len as u8;
        pos += 1;
        if pos + self.compression_methods_len > out.len() { return Err("buffer too small"); }
        out[pos..pos+self.compression_methods_len]
            .copy_from_slice(&self.compression_methods[..self.compression_methods_len]);
        pos += self.compression_methods_len;

        // extensions length + data
        if pos + 2 > out.len() { return Err("buffer too small"); }
        out[pos..pos+2].copy_from_slice(&(self.extensions_len as u16).to_be_bytes());
        pos += 2;
        if pos + self.extensions_len > out.len() { return Err("buffer too small"); }
        out[pos..pos+self.extensions_len].copy_from_slice(&self.extensions[..self.extensions_len]);
        pos += self.extensions_len;

        Ok(pos)
    }

    pub const fn total_len(&self) -> usize {
        2 + 32 + 1 + self.session_id_len + 2 + self.cipher_suites_len * 2
            + 1 + self.compression_methods_len + 2 + self.extensions_len
    }
}

// ----------------------------------------------------------------------------
//  Handshake Parser (zero-alloc)
// ----------------------------------------------------------------------------

pub struct HandshakeParser;

impl HandshakeParser {
    pub fn parse_message(data: &[u8]) -> Result<(HandshakeHeader, &[u8]), &'static str> {
        let header = HandshakeHeader::parse(data)?;
        let total = header.total_len();
        if data.len() < total {
            return Err("truncated handshake message");
        }
        let body_start = TLS_HANDSHAKE_HEADER_LEN;
        let body = &data[body_start..total];
        Ok((header, body))
    }

    pub const fn event_from_message_type(msg_type: u8) -> u8 {
        msg_type  // Semplificato: restituisce il tipo direttamente
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handshake_header_roundtrip() {
        let original = HandshakeHeader::new(TLS_HANDSHAKE_CLIENT_HELLO, 1024);
        let mut buf = [0u8; 4];
        original.serialize(&mut buf).unwrap();
        let parsed = HandshakeHeader::parse(&buf).unwrap();
        assert_eq!(original.msg_type, parsed.msg_type);
        assert_eq!(original.length.to_u32(), parsed.length.to_u32());
    }

    #[test]
    fn test_client_hello() {
        let mut ch = ClientHello::new();
        ch.random = [0xAA; 32];
        ch.cipher_suites[0] = 0x1301;
        ch.cipher_suites[1] = 0x1302;
        ch.cipher_suites_len = 2;

        let mut buf = [0u8; 512];
        let len = ch.serialize(&mut buf).unwrap();
        assert_eq!(len, ch.total_len());
    }
}
