//! TLS 1.3 State Machine (no_std, zero-alloc)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsState {
    /// Handshake non iniziato
    Start,
    /// ClientHello inviato, in attesa di risposta
    ClientHelloSent,
    /// Server ha richiesto HelloRetryRequest
    HelloRetryRequested,
    /// ServerHello ricevuto
    ServerHelloReceived,
    /// EncryptedExtensions ricevuti
    EncryptedExtensionsReceived,
    /// Certificate ricevuto
    CertificateReceived,
    /// CertificateVerify ricevuto
    CertificateVerifyReceived,
    /// Finished ricevuto
    FinishedReceived,
    /// Handshake completato
    ApplicationData,
    /// Connessione chiusa
    Closed,
    /// Errore
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsEvent {
    None,
    ClientHello,
    ServerHello,
    HelloRetryRequest,
    EncryptedExtensions,
    Certificate,
    CertificateVerify,
    Finished,
    NewSessionTicket,
    ApplicationData,
    Alert,
    InvalidMessage,
}

impl TlsState {
    pub const fn is_handshake_complete(&self) -> bool {
        matches!(self, TlsState::FinishedReceived | TlsState::ApplicationData)
    }

    pub const fn is_active(&self) -> bool {
        !matches!(self, TlsState::Closed | TlsState::Error)
    }
}

/// State Machine TLS 1.3
pub struct TlsStateMachine {
    state: TlsState,
    handshake_count: u8,
}

impl TlsStateMachine {
    pub const fn new() -> Self {
        Self {
            state: TlsState::Start,
            handshake_count: 0,
        }
    }

    pub const fn state(&self) -> TlsState {
        self.state
    }

    pub const fn handshake_count(&self) -> u8 {
        self.handshake_count
    }

    pub fn process_event(&mut self, event: TlsEvent) -> Result<TlsState, &'static str> {
        let next = match (self.state, event) {
            // Start → ClientHelloSent
            (TlsState::Start, TlsEvent::ClientHello) => {
                self.handshake_count = 1;
                TlsState::ClientHelloSent
            }

            // ClientHelloSent → ServerHelloReceived (o HRR)
            (TlsState::ClientHelloSent, TlsEvent::ServerHello) => {
                self.handshake_count += 1;
                TlsState::ServerHelloReceived
            }
            (TlsState::ClientHelloSent, TlsEvent::HelloRetryRequest) => {
                self.handshake_count += 1;
                TlsState::HelloRetryRequested
            }

            // HelloRetryRequested → ClientHelloSent (rimando)
            (TlsState::HelloRetryRequested, TlsEvent::ClientHello) => {
                self.handshake_count += 1;
                TlsState::ClientHelloSent
            }

            // ServerHelloReceived → EncryptedExtensionsReceived
            (TlsState::ServerHelloReceived, TlsEvent::EncryptedExtensions) => {
                self.handshake_count += 1;
                TlsState::EncryptedExtensionsReceived
            }

            // EncryptedExtensionsReceived → CertificateReceived
            (TlsState::EncryptedExtensionsReceived, TlsEvent::Certificate) => {
                self.handshake_count += 1;
                TlsState::CertificateReceived
            }

            // CertificateReceived → CertificateVerifyReceived
            (TlsState::CertificateReceived, TlsEvent::CertificateVerify) => {
                self.handshake_count += 1;
                TlsState::CertificateVerifyReceived
            }

            // CertificateVerifyReceived → FinishedReceived
            (TlsState::CertificateVerifyReceived, TlsEvent::Finished) => {
                self.handshake_count += 1;
                TlsState::FinishedReceived
            }

            // FinishedReceived → ApplicationData
            (TlsState::FinishedReceived, TlsEvent::ApplicationData) => {
                TlsState::ApplicationData
            }

            // Alert → Closed (da qualsiasi stato)
            (_state, TlsEvent::Alert) => TlsState::Closed,

            // Transizioni non valide
            (_state, _) => {
                return Err("invalid state transition");
            }
        };

        self.state = next;
        Ok(next)
    }

    pub const fn is_event_valid(&self, event: TlsEvent) -> bool {
        match (self.state, event) {
            (TlsState::Start, TlsEvent::ClientHello) => true,
            (TlsState::ClientHelloSent, TlsEvent::ServerHello) => true,
            (TlsState::ClientHelloSent, TlsEvent::HelloRetryRequest) => true,
            (TlsState::HelloRetryRequested, TlsEvent::ClientHello) => true,
            (TlsState::ServerHelloReceived, TlsEvent::EncryptedExtensions) => true,
            (TlsState::EncryptedExtensionsReceived, TlsEvent::Certificate) => true,
            (TlsState::CertificateReceived, TlsEvent::CertificateVerify) => true,
            (TlsState::CertificateVerifyReceived, TlsEvent::Finished) => true,
            (TlsState::FinishedReceived, TlsEvent::ApplicationData) => true,
            (_state, TlsEvent::Alert) => true,
            _ => false,
        }
    }

    pub fn reset(&mut self) {
        self.state = TlsState::Start;
        self.handshake_count = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handshake_sequence() {
        let mut sm = TlsStateMachine::new();
        assert_eq!(sm.state(), TlsState::Start);

        sm.process_event(TlsEvent::ClientHello).unwrap();
        assert_eq!(sm.state(), TlsState::ClientHelloSent);

        sm.process_event(TlsEvent::ServerHello).unwrap();
        assert_eq!(sm.state(), TlsState::ServerHelloReceived);

        sm.process_event(TlsEvent::EncryptedExtensions).unwrap();
        assert_eq!(sm.state(), TlsState::EncryptedExtensionsReceived);

        sm.process_event(TlsEvent::Certificate).unwrap();
        assert_eq!(sm.state(), TlsState::CertificateReceived);

        sm.process_event(TlsEvent::CertificateVerify).unwrap();
        assert_eq!(sm.state(), TlsState::CertificateVerifyReceived);

        sm.process_event(TlsEvent::Finished).unwrap();
        assert_eq!(sm.state(), TlsState::FinishedReceived);

        sm.process_event(TlsEvent::ApplicationData).unwrap();
        assert_eq!(sm.state(), TlsState::ApplicationData);

        assert!(sm.is_handshake_complete());
    }

    #[test]
    fn test_invalid_transition() {
        let mut sm = TlsStateMachine::new();
        let result = sm.process_event(TlsEvent::ServerHello);
        assert!(result.is_err());

        sm.process_event(TlsEvent::Alert).unwrap();
        assert_eq!(sm.state(), TlsState::Closed);
    }

    #[test]
    fn test_hello_retry_request() {
        let mut sm = TlsStateMachine::new();
        sm.process_event(TlsEvent::ClientHello).unwrap();
        assert_eq!(sm.state(), TlsState::ClientHelloSent);

        sm.process_event(TlsEvent::HelloRetryRequest).unwrap();
        assert_eq!(sm.state(), TlsState::HelloRetryRequested);

        sm.process_event(TlsEvent::ClientHello).unwrap();
        assert_eq!(sm.state(), TlsState::ClientHelloSent);
    }
}
