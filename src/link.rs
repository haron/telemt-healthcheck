//! Proxy links: `tg://proxy?server=…&port=…&secret=…` and `https://t.me/proxy?…`.

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};

/// FakeTLS secrets start with this byte, followed by the 16-byte key and the TLS domain.
const FAKE_TLS_PREFIX: u8 = 0xee;

#[derive(PartialEq)]
pub struct Proxy {
    pub host: String,
    pub port: u16,
    pub key: [u8; 16],
    pub domain: String,
}

impl Proxy {
    /// `host:port`, safe to print: the secret stays out of the output.
    pub fn name(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

pub fn parse(link: &str) -> Result<Proxy, String> {
    let query = ["tg://proxy?", "https://t.me/proxy?", "http://t.me/proxy?"]
        .iter()
        .find_map(|prefix| link.strip_prefix(prefix))
        .ok_or("not a tg://proxy or https://t.me/proxy link")?;
    let param = |name: &str| {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))
            .filter(|v| !v.is_empty())
            .ok_or(format!("no {name}"))
    };
    let host = param("server")?.to_string();
    let port = param("port")?.parse().ok().filter(|&p| p != 0).ok_or("bad port")?;
    let secret = decode_secret(param("secret")?)?;
    let (key, domain) = match secret.split_first() {
        Some((&FAKE_TLS_PREFIX, rest)) if rest.len() > 16 => rest.split_at(16),
        _ => return Err("not a FakeTLS (ee) secret with a domain".into()),
    };
    Ok(Proxy {
        host,
        port,
        key: key.try_into().unwrap(),
        domain: String::from_utf8(domain.to_vec()).map_err(|_| "secret's domain isn't UTF-8")?,
    })
}

/// Clients take hex and base64url secrets (the latter with or without padding).
fn decode_secret(s: &str) -> Result<Vec<u8>, String> {
    hex::decode(s)
        .or_else(|_| URL_SAFE_NO_PAD.decode(s))
        .or_else(|_| URL_SAFE.decode(s))
        .map_err(|_| "secret is neither hex nor base64url".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "00112233445566778899aabbccddeeff";
    const DOMAIN_HEX: &str = "6578616d706c652e636f6d"; // example.com

    #[test]
    fn tg_link_with_hex_secret() {
        let p = parse(&format!(
            "tg://proxy?server=proxy.example&port=8443&secret=ee{KEY}{DOMAIN_HEX}"
        ))
        .unwrap();
        assert_eq!(
            (p.host.as_str(), p.port, p.domain.as_str()),
            ("proxy.example", 8443, "example.com")
        );
        assert_eq!(hex::encode(p.key), KEY);
        assert_eq!(p.name(), "proxy.example:8443");
    }

    #[test]
    fn t_me_link_with_base64url_secret() {
        let raw = hex::decode(format!("ee{KEY}{DOMAIN_HEX}")).unwrap();
        let link = format!(
            "https://t.me/proxy?secret={}&server=2001:db8::1&port=443",
            URL_SAFE_NO_PAD.encode(raw)
        );
        let p = parse(&link).unwrap();
        assert_eq!(
            (p.domain.as_str(), p.name().as_str()),
            ("example.com", "[2001:db8::1]:443")
        );
        assert_eq!(hex::encode(p.key), KEY);
    }

    #[test]
    fn rejects_non_fake_tls_and_incomplete_links() {
        for link in [
            format!("tg://proxy?server=h&port=443&secret=dd{KEY}"),
            format!("tg://proxy?server=h&port=443&secret={KEY}"),
            format!("tg://proxy?server=h&port=443&secret=ee{KEY}"),
            format!("tg://proxy?port=443&secret=ee{KEY}{DOMAIN_HEX}"),
            format!("tg://proxy?server=h&port=0&secret=ee{KEY}{DOMAIN_HEX}"),
            format!("tg://socks?server=h&port=443&secret=ee{KEY}{DOMAIN_HEX}"),
        ] {
            assert!(parse(&link).is_err(), "{link}");
        }
    }
}
