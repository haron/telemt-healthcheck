//! Checks telemt MTProto proxies end to end, the way a Telegram client does before logging in:
//! FakeTLS handshake → obfuscated2 → `req_pq_multi` → `resPQ` from a Telegram DC.

mod faketls;
mod link;
mod mtproto;

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::str::FromStr;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use telemt_proto::crypto::SecureRandom;

use link::Proxy;

const USAGE: &str = "\
Checks MTProto proxies with FakeTLS (ee) secrets end to end, no Telegram account needed.
  LINK   tg://proxy?server=HOST&port=PORT&secret=ee... or https://t.me/proxy?...

usage: telemt-healthcheck LINK1 [ LINK2 ... ]

environment variables: TIMEOUT=5 (seconds per proxy), DC=2 (Telegram DC to ask)

exit codes: 0 - all OK, 1 - usage, 2 - generic error, 10 - some of the proxies failed";

const EXIT_USAGE: u8 = 1;
const EXIT_ERROR: u8 = 2;
const EXIT_PROXY_FAILED: u8 = 10;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    }
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(EXIT_PROXY_FAILED),
        Err(e) => {
            eprintln!("telemt-healthcheck: {e}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

/// Checks every proxy in parallel, prints one line each in argument order; true if all passed.
fn run(links: &[String]) -> Result<bool, String> {
    let timeout = Some(Duration::from_secs(env_or("TIMEOUT", 5)?))
        .filter(|t| !t.is_zero())
        .ok_or("TIMEOUT must be positive")?;
    let dc = env_or("DC", 2)?;
    let proxies = parse_links(links)?;
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?;
    let rng = SecureRandom::new();

    Ok(thread::scope(|s| {
        let checks: Vec<_> = proxies
            .iter()
            .map(|p| s.spawn(|| check(p, since_epoch, timeout, dc, &rng)))
            .collect();
        let mut all_ok = true;
        for (proxy, check) in proxies.iter().zip(checks) {
            match check.join().expect("check thread panicked") {
                Ok(took) => println!("OK\t{}\t{}ms", proxy.name(), took.as_millis()),
                Err(e) => {
                    all_ok = false;
                    println!("FAIL\t{}\t{e}", proxy.name());
                }
            }
        }
        all_ok
    }))
}

/// Parsed proxies, each once, in first-seen order: the same proxy may come as differently
/// written links (parameter order, hex or base64 secret).
fn parse_links(links: &[String]) -> Result<Vec<Proxy>, String> {
    let mut proxies = Vec::new();
    for (i, l) in links.iter().enumerate() {
        // Errors name the argument, not the link: it holds the secret.
        let proxy = link::parse(l).map_err(|e| format!("argument {}: {e}", i + 1))?;
        if !proxies.contains(&proxy) {
            proxies.push(proxy);
        }
    }
    Ok(proxies)
}

/// One proxy, start to finish within `timeout`; returns the time it took.
fn check(
    proxy: &Proxy,
    since_epoch: Duration,
    timeout: Duration,
    dc: i16,
    rng: &SecureRandom,
) -> Result<Duration, String> {
    let start = Instant::now();
    let mut conn = Conn::open(&proxy.host, proxy.port, start + timeout).map_err(|e| format!("connect: {e}"))?;

    let hello = faketls::client_hello(&proxy.key, &proxy.domain, since_epoch.as_secs() as u32, rng);
    conn.write_all(&hello)
        .map_err(|e| format!("tls: {}", faketls::describe(&e)))?;
    faketls::read_server_flight(&mut conn, &proxy.key, &faketls::digest(&hello)).map_err(|e| format!("tls: {e}"))?;

    let mut obfs = mtproto::Obfuscated2::new(&proxy.key, dc, rng);
    let nonce: mtproto::Nonce = rng.bytes(16).try_into().unwrap();
    let request = obfs
        .encryptor
        .encrypt(&mtproto::req_pq_multi(&nonce, mtproto::msg_id(since_epoch), rng));
    let data = faketls::app_data(&[&obfs.header[..], &request].concat());
    conn.write_all(&[&faketls::CHANGE_CIPHER_SPEC[..], &data].concat())
        .map_err(|e| format!("mtproto: {}", faketls::describe(&e)))?;
    mtproto::read_res_pq(&mut conn, &mut obfs.decryptor, &nonce).map_err(|e| format!("mtproto: {e}"))?;
    Ok(start.elapsed())
}

/// A TCP connection whose reads and writes all share one deadline.
struct Conn {
    stream: TcpStream,
    deadline: Instant,
}

impl Conn {
    fn open(host: &str, port: u16, deadline: Instant) -> io::Result<Self> {
        let mut last_err = io::Error::new(io::ErrorKind::NotFound, "no addresses");
        for addr in (host, port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&addr, Self::left(deadline)?) {
                Ok(stream) => return Ok(Self { stream, deadline }),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn left(deadline: Instant) -> io::Result<Duration> {
        Some(deadline.saturating_duration_since(Instant::now()))
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(Self::left(self.deadline)?))?;
        self.stream.read(buf)
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(Self::left(self.deadline)?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn env_or<T: FromStr>(name: &str, default: T) -> Result<T, String> {
    match std::env::var(name) {
        Ok(v) => v.parse().map_err(|_| format!("bad {name}: {v}")),
        Err(_) => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_links_are_checked_once() {
        let a = "tg://proxy?server=a.example&port=443&secret=ee00112233445566778899aabbccddeeff6578616d706c652e636f6d";
        let a_reordered = "https://t.me/proxy?port=443&secret=7gARIjNEVWZ3iJmqu8zd7v9leGFtcGxlLmNvbQ&server=a.example";
        let b = "tg://proxy?server=b.example&port=443&secret=ee00112233445566778899aabbccddeeff6578616d706c652e636f6d";
        let links = [a, b, a_reordered, a, b].map(String::from);
        let names: Vec<_> = parse_links(&links).unwrap().iter().map(Proxy::name).collect();
        assert_eq!(names, ["a.example:443", "b.example:443"]);
    }
}
