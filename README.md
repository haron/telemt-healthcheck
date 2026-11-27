# telemt-healthcheck

Checks [telemt](https://github.com/telemt/telemt) MTProto proxies end to end,
the way a Telegram client does before logging in: FakeTLS handshake,
obfuscated2, `req_pq_multi`, and a `resPQ` back from a Telegram DC. No Telegram
account needed. Takes `ee` (FakeTLS) secrets only.

telemt's own crypto and protocol code is compiled in from the `telemt`
submodule (`telemt-proto`), and the tests run the client against telemt's
server-side checks.

```sh
telemt-healthcheck 'tg://proxy?server=a.example&port=443&secret=ee...' ...
```

```text
OK	a.example:443	218ms
FAIL	b.example:443	tls: server HMAC mismatch (wrong secret, or ...)
```

- Links: `tg://proxy?...` or `https://t.me/proxy?...`, hex or base64url secret.
- Exit codes: 0 all ok, 1 usage, 2 bad link or other error, 10 at least one
  proxy failed.
- Env: `TIMEOUT` seconds per proxy (5), `DC` to ask (2).
- Failures name the stage: `connect`, `tls` (proxy unreachable or secret
  rejected), `mtproto` (proxy accepted us, but Telegram didn't answer).

## Build

```sh
git clone --recursive https://github.com/haron/telemt-healthcheck
cargo build --release  # host
make build             # static Linux binary via docker, ARCH=arm64|amd64
make build-macos       # universal macOS binary, rustup kept in target/
make test linter
make clean             # wipe target/ except the rustup toolchain
```
