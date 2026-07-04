//! TLS Record Layer (no_std, zero-alloc)

use core::ops::Range;

// ----------------------------------------------------------------------------
//  Costanti
// ----------------------------------------------------------------------------

pub const TLS_RECORD_HEADER_LEN: usize = 5;

pub const TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC: u8 = 20;
pub const TLS_CONTENT_TYPE_ALERT: u8 = 21;
pub const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 22;
pub const TLS_CONTENT_TYPE_APPLICATION_DATA: u8 = 23;

pub const TLS_LEGACY_VERSION_1_2: u16 = 0x0303;
pub const TLS_LEGACY_VERSION_1_3: u16 = 0x0304;

pub const TLS_MAX_RECORD_PAYLOAD: usize = 16384;

// ----------------------------------------------------------------------------
//  TLS Record Header
// ----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRecordHeader {
    pub content_type: u8,
    pub version: u16,
    pub length: u16,
}

impl TlsRecordHeader {
    pub const fn new(content_type: u8, length: usize) -> Self {
        Self {
            content_type,
            version: TLS_LEGACY_VERSION_1_2,
            length: length as u16,
        }
    }

    pub const fn total_len(&self) -> usize {
        TLS_RECORD_HEADER_LEN + self.length as usize
    }

    pub fn serialize(&self, out: &mut [u8]) -> Result<usize, &'static str> {
        if out.len() < TLS_RECORD_HEADER_LEN {
            return Err("buffer too small");
        }
        out[0] = self.content_type;
        out[1] = (self.version >> 8) as u8;
        out[2] = self.version as u8;
        out[3] = (self.length >> 8) as u8;
        out[4] = self.length as u8;
        Ok(TLS_RECORD_HEADER_LEN)
    }

    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < TLS_RECORD_HEADER_LEN {
            return Err("truncated record header");
        }
        let content_type = data[0];
        let version = u16::from_be_bytes([data[1], data[2]]);
        let length = u16::from_be_bytes([data[3], data[4]]);

        if !matches!(content_type,
            TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC |
            TLS_CONTENT_TYPE_ALERT |
            TLS_CONTENT_TYPE_HANDSHAKE |
            TLS_CONTENT_TYPE_APPLICATION_DATA
        ) {
            return Err("invalid content type");
        }

        if length as usize > TLS_MAX_RECORD_PAYLOAD {
            return Err("record too large");
        }

        Ok(Self { content_type, version, length })
    }

    pub const fn is_complete(data: &[u8]) -> bool {
        if data.len() < TLS_RECORD_HEADER_LEN {
            return false;
        }
        let length = u16::from_be_bytes([data[3], data[4]]) as usize;
        data.len() >= TLS_RECORD_HEADER_LEN + length
    }

    pub const fn payload_range(&self) -> Range<usize> {
        TLS_RECORD_HEADER_LEN .. TLS_RECORD_HEADER_LEN + self.length as usize
    }
}

// ----------------------------------------------------------------------------
//  Record Builder (zero-alloc)
// ----------------------------------------------------------------------------

pub struct TlsRecordBuilder<const MAX_PAYLOAD: usize> {
    header: TlsRecordHeader,
    payload: [u8; MAX_PAYLOAD],
    payload_len: usize,
}

impl<const MAX_PAYLOAD: usize> TlsRecordBuilder<MAX_PAYLOAD> {
    pub const fn new() -> Self {
        Self {
            header: TlsRecordHeader::new(0, 0),
            payload: [0u8; MAX_PAYLOAD],
            payload_len: 0,
        }
    }

    pub fn content_type(&mut self, ct: u8) -> &mut Self {
        self.header.content_type = ct;
        self
    }

    pub fn version(&mut self, v: u16) -> &mut Self {
        self.header.version = v;
        self
    }

    pub fn payload(&mut self, payload: &[u8]) -> Result<&mut Self, &'static str> {
        if payload.len() > MAX_PAYLOAD {
            return Err("payload too large");
        }
        self.payload[..payload.len()].copy_from_slice(payload);
        self.payload_len = payload.len();
        self.header.length = payload.len() as u16;
        Ok(self)
    }

    pub fn build(&self, out: &mut [u8]) -> Result<usize, &'static str> {
        let total = TLS_RECORD_HEADER_LEN + self.payload_len;
        if out.len() < total {
            return Err("buffer too small");
        }

        self.header.serialize(out)?;
        out[TLS_RECORD_HEADER_LEN..total].copy_from_slice(&self.payload[..self.payload_len]);
        Ok(total)
    }

    pub const fn total_len(&self) -> usize {
        TLS_RECORD_HEADER_LEN + self.payload_len
    }
}

// ----------------------------------------------------------------------------
//  Record Parser (zero-alloc)
// ----------------------------------------------------------------------------

pub struct TlsRecordParser;

impl TlsRecordParser {
    pub fn parse_record(data: &[u8]) -> Result<(TlsRecordHeader, &[u8]), &'static str> {
        let header = TlsRecordHeader::parse(data)?;
        let payload_start = TLS_RECORD_HEADER_LEN;
        let payload_end = payload_start + header.length as usize;
        
        if data.len() < payload_end {
            return Err("truncated record");
        }
        
        let payload = &data[payload_start..payload_end];
        Ok((header, payload))
    }

    pub const fn record_len(data: &[u8]) -> Result<usize, &'static str> {
        if data.len() < TLS_RECORD_HEADER_LEN {
            return Err("truncated");
        }
        let length = u16::from_be_bytes([data[3], data[4]]) as usize;
        Ok(TLS_RECORD_HEADER_LEN + length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_record_header_roundtrip() {
        let original = TlsRecordHeader::new(TLS_CONTENT_TYPE_HANDSHAKE, 64);
        let mut buf = [0u8; 5];
        original.serialize(&mut buf).unwrap();
        let parsed = TlsRecordHeader::parse(&buf).unwrap();
        assert_eq!(original.content_type, parsed.content_type);
        assert_eq!(original.version, parsed.version);
        assert_eq!(original.length, parsed.length);
    }

    #[test]
    fn test_record_builder() {
        let mut builder = TlsRecordBuilder::<16>::new();
        let payload = [0x01, 0x02, 0x03, 0x04];
        
        builder
            .content_type(TLS_CONTENT_TYPE_APPLICATION_DATA)
            .payload(&payload).unwrap();
        
        let mut buf = [0u8; 9];
        let len = builder.build(&mut buf).unwrap();
        assert_eq!(len, 9);
        
        let header = TlsRecordHeader::parse(&buf).unwrap();
        assert_eq!(header.content_type, TLS_CONTENT_TYPE_APPLICATION_DATA);
        assert_eq!(header.length, 4);
    }
}
