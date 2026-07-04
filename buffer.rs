//! TLS Stream Buffer (no_std, zero-alloc, circular buffer)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsStreamBuffer<const CAP: usize> {
    data: [u8; CAP],
    head: usize,
    tail: usize,
    len: usize,
}

impl<const CAP: usize> TlsStreamBuffer<CAP> {
    pub const fn new() -> Self {
        Self {
            data: [0u8; CAP],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn is_full(&self) -> bool {
        self.len == CAP
    }

    pub const fn capacity(&self) -> usize {
        CAP
    }

    pub const fn available(&self) -> usize {
        CAP - self.len
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<usize, &'static str> {
        let available = CAP - self.len;
        if bytes.len() > available {
            return Err("buffer overflow");
        }

        let first_chunk = core::cmp::min(bytes.len(), CAP - self.tail);
        self.data[self.tail..self.tail + first_chunk].copy_from_slice(&bytes[..first_chunk]);
        
        if bytes.len() > first_chunk {
            let remaining = bytes.len() - first_chunk;
            self.data[0..remaining].copy_from_slice(&bytes[first_chunk..]);
            self.tail = remaining;
        } else {
            self.tail += first_chunk;
            if self.tail == CAP {
                self.tail = 0;
            }
        }

        self.len += bytes.len();
        Ok(bytes.len())
    }

    pub fn peek(&self) -> &[u8] {
        if self.is_empty() {
            return &[];
        }
        
        let end = core::cmp::min(self.head + self.len, CAP);
        &self.data[self.head..end]
    }

    pub fn peek_at(&self, offset: usize, len: usize) -> Result<&[u8], &'static str> {
        if offset + len > self.len {
            return Err("out of bounds");
        }
        
        let start = (self.head + offset) % CAP;
        if start + len <= CAP {
            Ok(&self.data[start..start + len])
        } else {
            // Wraps around: not supported in zero-alloc without copying
            Err("wrapped peek not supported")
        }
    }

    pub fn consume(&mut self, n: usize) -> Result<(), &'static str> {
        if n > self.len {
            return Err("consume more than available");
        }
        
        self.head += n;
        self.len -= n;
        
        if self.head == CAP {
            self.head = 0;
        }
        
        if self.len == 0 {
            self.head = 0;
            self.tail = 0;
        }
        
        Ok(())
    }

    pub fn discard(&mut self, n: usize) -> Result<(), &'static str> {
        self.consume(n)
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    pub fn as_slices(&self) -> (&[u8], &[u8]) {
        if self.is_empty() {
            return (&[], &[]);
        }
        
        let end = core::cmp::min(self.head + self.len, CAP);
        if self.head < end {
            (&self.data[self.head..end], &[])
        } else {
            (&self.data[self.head..CAP], &self.data[..end])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_buffer_push_peek_consume() {
        let mut buf = TlsStreamBuffer::<16>::new();
        assert!(buf.is_empty());
        
        buf.push(b"hello").unwrap();
        assert_eq!(buf.len(), 5);
        assert_eq!(buf.peek(), b"hello");
        
        buf.push(b" world").unwrap();
        assert_eq!(buf.len(), 11);
        assert_eq!(buf.peek(), b"hello world");
        
        buf.consume(6).unwrap();
        assert_eq!(buf.len(), 5);
        assert_eq!(buf.peek(), b"world");
    }

    #[test]
    fn test_buffer_wrap_around() {
        let mut buf = TlsStreamBuffer::<8>::new();
        
        buf.push(b"12345678").unwrap();
        assert!(buf.is_full());
        
        buf.consume(3).unwrap();
        assert_eq!(buf.len(), 5);
        assert_eq!(buf.peek(), b"45678");
        
        buf.push(b"abc").unwrap();
        assert_eq!(buf.len(), 8);
        assert_eq!(buf.peek(), b"45678abc");
    }

    #[test]
    fn test_buffer_as_slices() {
        let mut buf = TlsStreamBuffer::<8>::new();
        buf.push(b"12345678").unwrap();
        buf.consume(3).unwrap();
        buf.push(b"abc").unwrap();
        
        let (s1, s2) = buf.as_slices();
        assert_eq!(s1, b"45678");
        assert_eq!(s2, b"abc");
    }
}
