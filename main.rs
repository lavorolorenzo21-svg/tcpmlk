// ============================================================
// TLS 1.3 Client - Sequenza Stati con Parser
// ============================================================

mod mlk;
mod aes;
mod buffer;
mod state;
mod parser;
mod crafter;
mod mask;
mod handshake;
mod record;

use std::net::TcpStream;
use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

// Importa i moduli
use state::*;
use record::*;
use parser::*;

// ============================================================
// COSTANTI TLS
// ============================================================

const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 22;
const TLS_CONTENT_TYPE_APPLICATION_DATA: u8 = 23;
const TLS_CONTENT_TYPE_ALERT: u8 = 21;
const TLS_RECORD_HEADER_LEN: usize = 5;

// ============================================================
// SEQUENZA DEGLI STATI (ordine corretto)
// ============================================================

const STATE_SEQUENCE: [TlsState; 10] = [
    TlsState::Start,
    TlsState::ClientHelloSent,
    TlsState::ServerHelloReceived,
    TlsState::EncryptedExtensionsReceived,
    TlsState::CertificateReceived,
    TlsState::CertificateVerifyReceived,
    TlsState::FinishedReceived,
    TlsState::ApplicationData,
    TlsState::Closed,
    TlsState::Error,
];

// ============================================================
// STATE TRACKER (gestisce la sequenza)
// ============================================================

pub struct StateTracker {
    sequence: [TlsState; 10],
    current_index: usize,
    max_index: usize,
    history: Vec<(usize, TlsState)>,
}

impl StateTracker {
    pub const fn new() -> Self {
        Self {
            sequence: STATE_SEQUENCE,
            current_index: 0,
            max_index: 0,
            history: Vec::new(),
        }
    }

    pub fn current_state(&self) -> TlsState {
        self.sequence[self.current_index]
    }

    pub fn current_index(&self) -> usize {
        self.current_index
    }

    pub fn next_state(&self) -> Option<TlsState> {
        if self.current_index + 1 < self.sequence.len() {
            Some(self.sequence[self.current_index + 1])
        } else {
            None
        }
    }

    /// Avanza al prossimo stato nella sequenza
    pub fn advance(&mut self) -> Result<TlsState, &'static str> {
        if self.current_index + 1 >= self.sequence.len() {
            return Err("cannot advance beyond last state");
        }
        self.current_index += 1;
        if self.current_index > self.max_index {
            self.max_index = self.current_index;
        }
        self.history.push((self.current_index, self.sequence[self.current_index]));
        Ok(self.sequence[self.current_index])
    }

    /// Controlla se lo stato ricevuto è il prossimo atteso
    pub fn is_next_expected(&self, state: TlsState) -> bool {
        if let Some(next) = self.next_state() {
            next == state
        } else {
            false
        }
    }

    /// Verifica se lo stato corrente è valido per l'evento
    pub fn is_valid_transition(&self, event: TlsEvent) -> bool {
        let current = self.current_state();
        match (current, event) {
            (TlsState::Start, TlsEvent::ClientHello) => true,
            (TlsState::ClientHelloSent, TlsEvent::ServerHello) => true,
            (TlsState::ClientHelloSent, TlsEvent::HelloRetryRequest) => true,
            (TlsState::ServerHelloReceived, TlsEvent::EncryptedExtensions) => true,
            (TlsState::EncryptedExtensionsReceived, TlsEvent::Certificate) => true,
            (TlsState::CertificateReceived, TlsEvent::CertificateVerify) => true,
            (TlsState::CertificateVerifyReceived, TlsEvent::Finished) => true,
            (TlsState::FinishedReceived, TlsEvent::ApplicationData) => true,
            (_, TlsEvent::Alert) => true,
            _ => false,
        }
    }

    /// Resetta la sequenza (torna a Start)
    pub fn reset(&mut self) {
        self.current_index = 0;
        self.history.clear();
    }

    /// Mostra la sequenza corrente
    pub fn print_status(&self) {
        println!("📍 Stato: {:?} (indice {}/{})", 
            self.current_state(), self.current_index, self.sequence.len() - 1);
        if !self.history.is_empty() {
            println!("   Storico: {:?}", self.history);
        }
    }
}

// ============================================================
// GENERAZIONE RANDOM
// ============================================================

fn generate_random() -> [u8; 32] {
    let mut buf = [0u8; 32];
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    
    let mut hasher = DefaultHasher::new();
    now.hash(&mut hasher);
    let hash = hasher.finish();
    
    for i in 0..32 {
        buf[i] = ((hash >> ((i % 8) * 8)) & 0xFF) as u8;
        buf[i] ^= (i * 0xA5) as u8;
        buf[i] ^= (i * 0x5A) as u8;
    }
    buf
}

// ============================================================
// COSTRUZIONE CLIENTHELLO
// ============================================================

fn build_client_hello(random: &[u8; 32]) -> Vec<u8> {
    let mut hello = Vec::new();
    
    hello.extend_from_slice(&0x0303u16.to_be_bytes());
    hello.extend_from_slice(random);
    hello.push(0);
    
    let suites = [0x13, 0x02, 0x13, 0x01, 0x13, 0x03];
    hello.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    hello.extend_from_slice(&suites);
    hello.extend_from_slice(&[1, 0]);
    
    let mut extensions = Vec::new();
    
    // SNI
    let sni_host = b"google.com";
    let mut sni = Vec::new();
    sni.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
    sni.extend_from_slice(sni_host);
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(&sni);
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_ext);
    
    // Supported versions
    extensions.extend_from_slice(&0x002Bu16.to_be_bytes());
    extensions.extend_from_slice(&0x0002u16.to_be_bytes());
    extensions.extend_from_slice(&0x0304u16.to_be_bytes());
    
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);
    
    hello
}

// ============================================================
// COSTRUZIONE RECORD TLS
// ============================================================

fn build_tls_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut builder = TlsRecordBuilder::<16384>::new();
    builder
        .content_type(content_type)
        .payload(payload)
        .unwrap();
    
    let mut out = vec![0u8; builder.total_len()];
    builder.build(&mut out).unwrap();
    out
}

// ============================================================
// ESTRAZIONE RECORD COMPLETO
// ============================================================

fn extract_complete_record(buffer: &[u8]) -> Option<(usize, Vec<u8>)> {
    if buffer.len() < TLS_RECORD_HEADER_LEN {
        return None;
    }
    let length = u16::from_be_bytes([buffer[3], buffer[4]]) as usize;
    let total = TLS_RECORD_HEADER_LEN + length;
    if buffer.len() >= total {
        Some((total, buffer[..total].to_vec()))
    } else {
        None
    }
}

// ============================================================
// CONVERSIONE DA TIPO HANDSHAKE A EVENTO
// ============================================================

fn handshake_type_to_event(hs_type: u8) -> TlsEvent {
    match hs_type {
        1  => TlsEvent::ClientHello,
        2  => TlsEvent::ServerHello,
        3  => TlsEvent::HelloRetryRequest,
        4  => TlsEvent::NewSessionTicket,
        8  => TlsEvent::EncryptedExtensions,
        11 => TlsEvent::Certificate,
        15 => TlsEvent::CertificateVerify,
        20 => TlsEvent::Finished,
        _  => TlsEvent::InvalidMessage,
    }
}

// ============================================================
// MAIN
// ============================================================

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("╔═══════════════════════════════════════════════╗");
    println!("║   TLS 1.3 Client - Sequenza Stati           ║");
    println!("║   (Parser conferma → Main decide)           ║");
    println!("╚═══════════════════════════════════════════════╝\n");

    // 1. Inizializza il tracker della sequenza
    let mut tracker = StateTracker::new();
    tracker.print_status();

    // 2. Genera random
    let random = generate_random();
    println!("🎲 Random generato: {:02x?}", &random[..4]);

    // 3. Costruisci ClientHello
    let client_hello = build_client_hello(&random);
    println!("📦 ClientHello: {} bytes", client_hello.len());

    // 4. Costruisci record TLS
    let record = build_tls_record(TLS_CONTENT_TYPE_HANDSHAKE, &client_hello);
    println!("📦 Record TLS: {} bytes", record.len());

    // 5. Connessione TCP
    let host = "google.com";
    let port = 443;
    println!("🔗 Connessione a {}:{}...", host, port);
    let mut stream = TcpStream::connect((host, port))?;
    println!("✅ Connessione TCP stabilita");

    // 6. INVIA CLIENTHELLO
    println!("📤 Invio ClientHello...");
    stream.write_all(&record)?;
    stream.flush()?;
    println!("   ✅ Inviato!");
    
    // Avanza al prossimo stato (Start → ClientHelloSent)
    tracker.advance()?;
    tracker.print_status();

    // 7. RICEVI RISPOSTA
    let mut buffer = [0u8; 8192];
    let mut response_data = Vec::new();
    let mut handshake_complete = false;

    println!("\n📨 In attesa di risposta...\n");

    let mut record_count = 0;

    while !handshake_complete {
        let n = stream.read(&mut buffer)?;
        if n == 0 { break; }
        response_data.extend_from_slice(&buffer[..n]);

        while let Some((total_len, record_data)) = extract_complete_record(&response_data) {
            response_data.drain(..total_len);

            // 🔍 PARSER: valida il record TLS
            let (header, payload) = match TlsRecordParser::parse_record(&record_data) {
                Ok(h) => h,
                Err(e) => {
                    println!("❌ Parsing record fallito: {}", e);
                    continue;
                }
            };
            record_count += 1;

            println!("📨 [Record #{}]", record_count);
            println!("   Content-Type: {}", header.content_type);
            println!("   Version: 0x{:04X}", header.version);
            println!("   Length: {} bytes", header.length);

            match header.content_type {
                TLS_CONTENT_TYPE_HANDSHAKE => {
                    println!("   📋 Handshake message:");
                    if payload.len() >= 4 {
                        let hs_type = payload[0];
                        let hs_len = u32::from_be_bytes([0, payload[1], payload[2], payload[3]]) as usize;
                        let hs_name = match hs_type {
                            1 => "ClientHello",
                            2 => "ServerHello",
                            3 => "HelloRetryRequest",
                            4 => "NewSessionTicket",
                            8 => "EncryptedExtensions",
                            11 => "Certificate",
                            15 => "CertificateVerify",
                            20 => "Finished",
                            _ => "Unknown",
                        };
                        println!("      Type: {} ({})", hs_type, hs_name);
                        println!("      Length: {} bytes", hs_len);

                        // 🔍 PARSER CONFERMA il tipo di messaggio
                        let event = handshake_type_to_event(hs_type);
                        println!("      🔍 Parser conferma: {:?}", event);

                        // 🧠 MAIN DECIDE se è una transizione valida
                        if tracker.is_valid_transition(event) {
                            println!("      ✅ Transizione valida da {:?} per evento {:?}", 
                                tracker.current_state(), event);
                            
                            // ✅ AVANZA AL PROSSIMO STATO
                            match tracker.advance() {
                                Ok(new_state) => {
                                    println!("      ✅ Avanzato a: {:?}", new_state);
                                    tracker.print_status();
                                    
                                    if new_state == TlsState::FinishedReceived {
                                        handshake_complete = true;
                                        println!("      🏁 Handshake completato!");
                                    }
                                }
                                Err(e) => {
                                    println!("      ❌ Errore avanzamento: {}", e);
                                }
                            }
                        } else {
                            // ❌ Transizione non valida per lo stato corrente
                            println!("      ❌ Transizione non valida per lo stato corrente: {:?}", 
                                tracker.current_state());
                        }
                    }
                }

                TLS_CONTENT_TYPE_APPLICATION_DATA => {
                    println!("   📝 Application Data: {} bytes", payload.len());
                    let display_len = payload.len().min(200);
                    if let Ok(text) = std::str::from_utf8(&payload[..display_len]) {
                        println!("   📄 {}", text);
                    }
                    handshake_complete = true;
                }

                TLS_CONTENT_TYPE_ALERT => {
                    if payload.len() >= 2 {
                        let level = payload[0];
                        let desc = payload[1];
                        println!("   ⚠️ Alert: level={}, desc={}", level, desc);
                        tracker.reset();
                        tracker.print_status();
                    }
                }

                _ => {
                    println!("   ❓ Unknown content type: {}", header.content_type);
                }
            }
            println!();
        }
    }

    // 8. RIEPILOGO
    println!("\n📊 Riepilogo:");
    println!("   Record ricevuti: {}", record_count);
    println!("   Stato finale: {:?}", tracker.current_state());
    println!("   Indice: {}/{}", tracker.current_index(), STATE_SEQUENCE.len() - 1);

    Ok(())
}
