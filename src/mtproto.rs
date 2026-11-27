//! obfuscated2 over the padded intermediate transport, and the first unencrypted MTProto
//! exchange: `req_pq_multi` → `resPQ`. Needs no auth key, so no Telegram account.

use std::io::Read;
use std::time::Duration;

use telemt_proto::crypto::{AesCtr, SecureRandom, sha256};
use telemt_proto::internal::intermediate_wire_len;
use telemt_proto::protocol::{
    DC_IDX_POS, HANDSHAKE_LEN, IV_LEN, PREKEY_LEN, PROTO_TAG_POS, ProtoTag, SKIP_LEN, generate_nonce,
    secure_padding_len, secure_payload_len_from_wire_len,
};

use crate::faketls;

/// TL constructor ids, little-endian on the wire.
const REQ_PQ_MULTI: u32 = 0xbe7e8ef1;
const RES_PQ: u32 = 0x05162463;

/// A resPQ is ~84 bytes; anything this long means we're decrypting garbage.
const MAX_RESPONSE_LEN: usize = 4096;

pub type Nonce = [u8; 16];

/// The client half of an obfuscated2 connection.
pub struct Obfuscated2 {
    /// The 64-byte handshake as sent: plain up to the protocol tag, encrypted from there.
    pub header: [u8; HANDSHAKE_LEN],
    /// Client → proxy, already advanced past the header.
    pub encryptor: AesCtr,
    /// Proxy → client.
    pub decryptor: AesCtr,
}

impl Obfuscated2 {
    /// Mirror of telemt's `ObfuscationParams::from_handshake`: what it decrypts with we encrypt
    /// with, and the reversed key material gives the proxy → client direction.
    pub fn new(key: &[u8; 16], dc: i16, rng: &SecureRandom) -> Self {
        let mut header = generate_nonce(|n| rng.bytes(n));
        header[PROTO_TAG_POS..PROTO_TAG_POS + 4].copy_from_slice(&ProtoTag::Secure.to_bytes());
        header[DC_IDX_POS..DC_IDX_POS + 2].copy_from_slice(&dc.to_le_bytes());

        let cipher = |prekey_iv: &[u8]| {
            let (prekey, iv) = prekey_iv.split_at(PREKEY_LEN);
            AesCtr::new(
                &sha256(&[prekey, key].concat()),
                u128::from_be_bytes(iv.try_into().unwrap()),
            )
        };
        let prekey_iv = &header[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];
        let mut encryptor = cipher(prekey_iv);
        let decryptor = cipher(&prekey_iv.iter().rev().copied().collect::<Vec<_>>());

        // Only the tag and DC go encrypted; the rest is the key material, sent plain.
        let encrypted = encryptor.encrypt(&header);
        header[PROTO_TAG_POS..].copy_from_slice(&encrypted[PROTO_TAG_POS..]);
        Self {
            header,
            encryptor,
            decryptor,
        }
    }
}

/// `req_pq_multi` as an unencrypted message, framed for the padded intermediate transport.
pub fn req_pq_multi(nonce: &Nonce, msg_id: u64, rng: &SecureRandom) -> Vec<u8> {
    let mut message = vec![0; 8]; // auth_key_id 0: unencrypted
    message.extend_from_slice(&msg_id.to_le_bytes());
    message.extend_from_slice(&20u32.to_le_bytes()); // message_data_length
    message.extend_from_slice(&REQ_PQ_MULTI.to_le_bytes());
    message.extend_from_slice(nonce);
    // 1..3 random bytes: the receiver strips the non-aligned tail
    let padding = rng.bytes(secure_padding_len(message.len(), rng));

    let mut frame = ((message.len() + padding.len()) as u32).to_le_bytes().to_vec();
    frame.extend(message);
    frame.extend(padding);
    frame
}

/// An MTProto message id for `since_epoch`: unix time in the high half, divisible by 4 as
/// client messages must be.
pub fn msg_id(since_epoch: Duration) -> u64 {
    let fraction = (u64::from(since_epoch.subsec_nanos()) << 32) / 1_000_000_000;
    ((since_epoch.as_secs() << 32) | fraction) & !3
}

/// Reads ApplicationData records until a whole frame is in, and checks it's our `resPQ`.
pub fn read_res_pq(r: &mut impl Read, decryptor: &mut AesCtr, nonce: &Nonce) -> Result<(), String> {
    let mut wire = Vec::new();
    let len = loop {
        if wire.len() >= 4 {
            let len = intermediate_wire_len(wire[..4].try_into().unwrap());
            if len > MAX_RESPONSE_LEN {
                return Err(format!("{len}-byte frame, not a resPQ"));
            }
            if wire.len() >= 4 + len {
                break len;
            }
        }
        let record = faketls::read_app_data(r)
            .map_err(|e| format!("no resPQ (does the proxy reach Telegram?): {}", faketls::describe(&e)))?;
        wire.extend(decryptor.decrypt(&record));
    };
    let body = &wire[4..4 + secure_payload_len_from_wire_len(len).ok_or("empty frame")?];

    if let Ok(code) = <[u8; 4]>::try_from(body) {
        return Err(format!("transport error {}", i32::from_le_bytes(code)));
    }
    if body.len() < 40 || body[..8] != [0; 8] {
        return Err("not an unencrypted MTProto message".into());
    }
    let constructor = u32::from_le_bytes(body[20..24].try_into().unwrap());
    if constructor != RES_PQ {
        return Err(format!("{constructor:#010x} instead of resPQ"));
    }
    if body[24..40] != nonce[..] {
        return Err("resPQ for another nonce".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use telemt_proto::protocol::{ObfuscationParams, ProtoTag};

    use super::*;

    const KEY: [u8; 16] = *b"0123456789abcdef";
    const NONCE: Nonce = *b"nonce-0123456789";

    /// The proxy's view of our handshake, as telemt derives it.
    fn proxy_side(header: &[u8; HANDSHAKE_LEN]) -> ObfuscationParams {
        let users = vec![("user".to_string(), KEY.to_vec())];
        ObfuscationParams::from_handshake(header, &users)
            .expect("telemt rejects the handshake")
            .0
    }

    /// A padded intermediate frame of `payload` from the proxy, split over two records.
    fn from_proxy(params: &ObfuscationParams, payload: &[u8]) -> Cursor<Vec<u8>> {
        let mut frame = ((payload.len() + 2) as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&[0xaa, 0xbb]);
        let wire = params.create_encryptor().encrypt(&frame);
        let (a, b) = wire.split_at(7);
        Cursor::new([faketls::app_data(a), faketls::app_data(b)].concat())
    }

    fn res_pq(nonce: &Nonce) -> Vec<u8> {
        let mut m = vec![0; 8]; // auth_key_id
        m.extend_from_slice(&0x6000_0000_0000_0001u64.to_le_bytes());
        m.extend_from_slice(&64u32.to_le_bytes());
        m.extend_from_slice(&RES_PQ.to_le_bytes());
        m.extend_from_slice(nonce);
        m.extend_from_slice(&[0x11; 48]); // server_nonce, pq, fingerprints: not ours to check
        m
    }

    #[test]
    fn telemt_reads_our_handshake_and_request() {
        let rng = SecureRandom::new();
        let mut o = Obfuscated2::new(&KEY, -3, &rng);
        let params = proxy_side(&o.header);
        assert_eq!((params.proto_tag, params.dc_idx), (ProtoTag::Secure, -3));

        let frame = req_pq_multi(&NONCE, 0x6000_0000_0000_0004, &rng);
        let mut proxy_in = params.create_decryptor();
        proxy_in.decrypt(&o.header);
        assert_eq!(proxy_in.decrypt(&o.encryptor.encrypt(&frame)), frame);

        let len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(len, frame.len() - 4);
        assert!(
            (41..=43).contains(&len),
            "40-byte message + 1..3 bytes of padding, got {len}"
        );
        assert_eq!(&frame[4..12], &[0; 8], "auth_key_id 0: unencrypted message");
        assert_eq!(&frame[24..28], &REQ_PQ_MULTI.to_le_bytes());
        assert_eq!(&frame[28..44], &NONCE);
    }

    #[test]
    fn accepts_our_res_pq_only() {
        let rng = SecureRandom::new();
        let mut o = Obfuscated2::new(&KEY, 2, &rng);
        let mut ok = from_proxy(&proxy_side(&o.header), &res_pq(&NONCE));
        read_res_pq(&mut ok, &mut o.decryptor, &NONCE).unwrap();

        let mut o = Obfuscated2::new(&KEY, 2, &rng);
        let mut other = from_proxy(&proxy_side(&o.header), &res_pq(b"someone-elses-nc"));
        let err = read_res_pq(&mut other, &mut o.decryptor, &NONCE).unwrap_err();
        assert!(err.contains("nonce"), "{err}");
    }

    #[test]
    fn reports_transport_errors() {
        let rng = SecureRandom::new();
        let mut o = Obfuscated2::new(&KEY, 2, &rng);
        let params = proxy_side(&o.header);
        let wire = params.create_encryptor().encrypt(&[4, 0, 0, 0, 0x6c, 0xfe, 0xff, 0xff]); // len 4, -404
        let err = read_res_pq(&mut Cursor::new(faketls::app_data(&wire)), &mut o.decryptor, &NONCE).unwrap_err();
        assert!(err.contains("-404"), "{err}");
    }
}
