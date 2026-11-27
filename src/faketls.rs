//! FakeTLS: the TLS 1.3 look-alike an `ee` secret wraps MTProto in.
//!
//! The client authenticates by putting HMAC-SHA256(key, ClientHello) into the ClientHello random,
//! the last 4 bytes XORed with the unix time. The proxy answers with a ServerHello, a
//! ChangeCipherSpec and one or more ApplicationData records, and puts
//! HMAC-SHA256(key, client random ‖ that whole flight) into the ServerHello random. A proxy that
//! doesn't accept the key hands the connection to the real site, whose random won't match.

use std::io::{self, Read};

use telemt_proto::crypto::{SecureRandom, sha256_hmac};
use telemt_proto::protocol::{
    MAX_TLS_PLAINTEXT_SIZE, TLS_DIGEST_LEN, TLS_DIGEST_POS, TLS_RECORD_ALERT, TLS_RECORD_APPLICATION,
    TLS_RECORD_CHANGE_CIPHER, TLS_RECORD_HANDSHAKE, TLS_VERSION, gen_fake_x25519_key, parse_tls_record_header,
};

pub type Digest = [u8; TLS_DIGEST_LEN];

/// Sent by the client before its first ApplicationData record, as in TLS 1.3 middlebox compatibility mode.
pub const CHANGE_CIPHER_SPEC: [u8; 6] = [TLS_RECORD_CHANGE_CIPHER, 0x03, 0x03, 0x00, 0x01, 0x01];

/// ClientHello handshake message size browsers pad to (517 bytes as a record).
const CLIENT_HELLO_LEN: usize = 512;

/// ApplicationData records we read looking for the end of the server flight. telemt sends a few
/// emulated certificate records and at most 4 session tickets; a real site keeps going.
const MAX_FLIGHT_APP_RECORDS: usize = 32;

const NOT_TELEMT: &str = "server HMAC mismatch (wrong secret, or the proxy handed us to the real site)";

const CIPHER_SUITES: [u8; 30] = [
    // TLS 1.3: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305
    0x13, 0x01, 0x13, 0x02, 0x13, 0x03, // TLS 1.2 ECDHE: AES-GCM, ChaCha20-Poly1305
    0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xcc, 0xa9, 0xcc, 0xa8, // legacy
    0xc0, 0x13, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f, 0x00, 0x35,
];

/// Builds an authenticated ClientHello record. Its random (at `TLS_DIGEST_POS`) is the digest the
/// server flight's HMAC is chained to.
pub fn client_hello(key: &[u8], domain: &str, unix_time: u32, rng: &SecureRandom) -> Vec<u8> {
    // A browser-like TLS 1.3 offer. telemt hands a hello without an x25519 key share, a TLS 1.3
    // suite, or h2/http1.1 in ALPN to the real site, and expects the SNI to be the secret's domain.
    let host = domain.as_bytes();
    let alpn = [u8_prefixed(b"h2"), u8_prefixed(b"http/1.1")].concat();
    let key_share = [&[0x00, 0x1d][..], &u16_prefixed(&gen_fake_x25519_key(rng))].concat();
    let mut ext = [
        (0x0000, u16_prefixed(&[&[0][..], &u16_prefixed(host)].concat())), // server_name: host_name
        (0x0017, vec![]),                                                  // extended_master_secret
        (0xff01, vec![0]),                                                 // renegotiation_info
        (0x000a, u16_prefixed(&[0x00, 0x1d, 0x00, 0x17, 0x00, 0x18])),     // groups: x25519, P-256, P-384
        (0x000b, u8_prefixed(&[0])),                                       // ec_point_formats: uncompressed
        (0x0023, vec![]),                                                  // session_ticket
        (0x0010, u16_prefixed(&alpn)),                                     // ALPN: h2, http/1.1
        (0x0005, vec![1, 0, 0, 0, 0]),                                     // status_request: OCSP
        (0x000d, u16_prefixed(&[4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1])), // signature_algorithms
        (0x0012, vec![]),                                                  // signed_certificate_timestamp
        (0x0033, u16_prefixed(&key_share)),                                // key_share: x25519
        (0x002d, u8_prefixed(&[1])),                                       // psk_key_exchange_modes: psk_dhe_ke
        (0x002b, u8_prefixed(&[0x03, 0x04, 0x03, 0x03])),                  // supported_versions: 1.3, 1.2
    ]
    .iter()
    .flat_map(|(kind, body): &(u16, Vec<u8>)| [&kind.to_be_bytes()[..], &u16_prefixed(body)].concat())
    .collect::<Vec<u8>>();

    let mut hello = vec![0x03, 0x03]; // legacy_version
    hello.extend_from_slice(&[0; TLS_DIGEST_LEN]); // random, the digest goes here
    hello.extend(u8_prefixed(&rng.bytes(32))); // legacy_session_id
    hello.extend(u16_prefixed(&CIPHER_SUITES));
    hello.extend_from_slice(&[1, 0]); // compression: null
    let unpadded = 4 + hello.len() + 2 + ext.len();
    if let Some(pad) = CLIENT_HELLO_LEN.checked_sub(unpadded + 4) {
        ext.extend_from_slice(&0x0015u16.to_be_bytes()); // padding
        ext.extend(u16_prefixed(&vec![0; pad]));
    }
    hello.extend(u16_prefixed(&ext));

    let mut record = vec![TLS_RECORD_HANDSHAKE, 0x03, 0x01, 0, 0, 0x01]; // record header, ClientHello
    record.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
    record.extend(hello);
    let record_len = (record.len() - 5) as u16;
    record[3..5].copy_from_slice(&record_len.to_be_bytes());

    let mut digest = sha256_hmac(key, &record);
    for (d, t) in digest[TLS_DIGEST_LEN - 4..].iter_mut().zip(unix_time.to_le_bytes()) {
        *d ^= t;
    }
    record[TLS_DIGEST_POS..TLS_DIGEST_POS + TLS_DIGEST_LEN].copy_from_slice(&digest);
    record
}

/// The digest (random) of a ClientHello built by [`client_hello`].
pub fn digest(client_hello: &[u8]) -> Digest {
    client_hello[TLS_DIGEST_POS..TLS_DIGEST_POS + TLS_DIGEST_LEN]
        .try_into()
        .unwrap()
}

/// Reads the server flight up to its last record and checks the ServerHello HMAC.
///
/// The flight is ServerHello, ChangeCipherSpec and a varying number of ApplicationData records,
/// and the HMAC covers all of them, so it's checked at every record boundary: the first match is
/// the flight's end. The proxy sends nothing else before our first data, so nothing is over-read.
pub fn read_server_flight(r: &mut impl Read, key: &[u8], client_digest: &Digest) -> Result<(), String> {
    let mut flight = read_record(r).map_err(|e| format!("no ServerHello: {}", describe(&e)))?;
    match (flight[0], flight.get(5)) {
        (TLS_RECORD_HANDSHAKE, Some(2)) if flight.len() >= TLS_DIGEST_POS + TLS_DIGEST_LEN => {}
        (TLS_RECORD_ALERT, _) => {
            return Err("TLS alert instead of ServerHello (SNI not the proxy's domain?)".into());
        }
        _ => return Err("no ServerHello".into()),
    }
    let server_digest: Digest = flight[TLS_DIGEST_POS..TLS_DIGEST_POS + TLS_DIGEST_LEN]
        .try_into()
        .unwrap();
    flight[TLS_DIGEST_POS..TLS_DIGEST_POS + TLS_DIGEST_LEN].fill(0);

    let not_telemt = |e: io::Error| format!("{NOT_TELEMT}: {}", describe(&e));
    let ccs = read_record(r).map_err(not_telemt)?;
    if ccs != CHANGE_CIPHER_SPEC {
        return Err(NOT_TELEMT.into());
    }
    flight.extend(ccs);
    for _ in 0..MAX_FLIGHT_APP_RECORDS {
        let record = read_record(r).map_err(not_telemt)?;
        if record[0] != TLS_RECORD_APPLICATION {
            return Err(NOT_TELEMT.into());
        }
        flight.extend(record);
        if sha256_hmac(key, &[&client_digest[..], &flight].concat()) == server_digest {
            return Ok(());
        }
    }
    Err(NOT_TELEMT.into())
}

/// Wraps bytes in ApplicationData records.
pub fn app_data(payload: &[u8]) -> Vec<u8> {
    payload
        .chunks(MAX_TLS_PLAINTEXT_SIZE)
        .flat_map(|chunk| [&[TLS_RECORD_APPLICATION][..], &TLS_VERSION, &u16_prefixed(chunk)].concat())
        .collect()
}

/// Reads one ApplicationData record and returns its payload.
pub fn read_app_data(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut record = read_record(r)?;
    match record[0] {
        TLS_RECORD_APPLICATION => Ok(record.split_off(5)),
        TLS_RECORD_ALERT => Err(io::Error::other("TLS alert")),
        kind => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected TLS record type {kind:#04x}"),
        )),
    }
}

/// A whole TLS record, header included.
fn read_record(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut record = vec![0; 5];
    r.read_exact(&mut record)?;
    let (_, len) = parse_tls_record_header(record[..5].try_into().unwrap())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "not a TLS record"))?;
    record.resize(5 + usize::from(len), 0);
    r.read_exact(&mut record[5..])?;
    Ok(record)
}

/// io errors as a check failure reads them. A socket timeout surfaces as `WouldBlock` on Unix.
pub fn describe(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::UnexpectedEof => "connection closed".into(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "timed out".into(),
        _ => e.to_string(),
    }
}

fn u8_prefixed(body: &[u8]) -> Vec<u8> {
    [&[u8::try_from(body.len()).unwrap()][..], body].concat()
}

fn u16_prefixed(body: &[u8]) -> Vec<u8> {
    [&u16::try_from(body.len()).unwrap().to_be_bytes()[..], body].concat()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use telemt_proto::internal;
    use telemt_proto::protocol::extract_sni_from_client_hello;
    use telemt_proto::protocol::{ClientHelloTlsVersion, build_server_hello, validate_tls_handshake};
    use telemt_proto::protocol::{detect_client_hello_tls_version, extract_alpn_from_client_hello};

    use super::*;

    const KEY: [u8; 16] = *b"0123456789abcdef";
    const OTHER_KEY: [u8; 16] = *b"fedcba9876543210";

    fn now() -> u32 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32
    }

    fn users(key: &[u8]) -> Vec<(String, Vec<u8>)> {
        vec![("user".to_string(), key.to_vec())]
    }

    #[test]
    fn telemt_accepts_client_hello() {
        let rng = SecureRandom::new();
        let hello = client_hello(&KEY, "example.com", now(), &rng);
        assert_eq!(hello.len(), 517, "the usual padded size");
        assert!(validate_tls_handshake(&hello, &users(&KEY), false).is_some());
        assert!(validate_tls_handshake(&hello, &users(&OTHER_KEY), false).is_none());
        assert_eq!(extract_sni_from_client_hello(&hello).as_deref(), Some("example.com"));
        assert!(matches!(
            detect_client_hello_tls_version(&hello),
            Some(ClientHelloTlsVersion::Tls13)
        ));
        assert!(extract_alpn_from_client_hello(&hello).iter().any(|p| p == b"h2"));
        assert!(
            internal::key_share_group(&hello).is_some(),
            "no key share: telemt would mask us"
        );
    }

    #[test]
    fn telemt_rejects_stale_client_hello() {
        let hello = client_hello(&KEY, "example.com", now() - 3600, &SecureRandom::new());
        assert!(validate_tls_handshake(&hello, &users(&KEY), false).is_none());
    }

    #[test]
    fn reads_telemt_server_flight_up_to_its_end() {
        let rng = SecureRandom::new();
        let hello = client_hello(&KEY, "example.com", now(), &rng);
        let v = validate_tls_handshake(&hello, &users(&KEY), false).unwrap();
        for tickets in [0, 3] {
            let mut stream = build_server_hello(&KEY, &v.digest, &v.session_id, 2000, &rng, None, tickets);
            let next = app_data(b"relayed data");
            stream.extend_from_slice(&next);
            let mut r = Cursor::new(stream);
            read_server_flight(&mut r, &KEY, &digest(&hello)).unwrap();
            assert_eq!(read_app_data(&mut r).unwrap(), b"relayed data", "{tickets} tickets");
        }
    }

    #[test]
    fn rejects_flight_signed_with_another_key() {
        let rng = SecureRandom::new();
        let hello = client_hello(&KEY, "example.com", now(), &rng);
        let flight = build_server_hello(&OTHER_KEY, &digest(&hello), &[0; 32], 2000, &rng, None, 0);
        let err = read_server_flight(&mut Cursor::new(flight), &KEY, &digest(&hello)).unwrap_err();
        assert!(err.contains("HMAC"), "{err}");
    }

    #[test]
    fn app_data_splits_long_payloads() {
        let payload: Vec<u8> = (0..40_000u32).map(|i| i as u8).collect();
        let mut r = Cursor::new(app_data(&payload));
        let mut got = Vec::new();
        while (r.position() as usize) < r.get_ref().len() {
            got.extend(read_app_data(&mut r).unwrap());
        }
        assert_eq!(got, payload);
    }
}
