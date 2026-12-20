# barenet

TLS 1.3, HTTP/1.1, WebSocket, JSON and a linear-time regex in plain Rust, with nothing but `std`:
no dependencies, no `unsafe`, no async runtime.

只靠 `std` 的 TLS 1.3、HTTP/1.1、WebSocket、JSON 與正規表示式。沒有外部套件、沒有 `unsafe`、沒有 async。

> **Not audited. Do not protect anything that matters with it.**
> The cryptography was written by hand and checked only against published test vectors and a few public
> servers. Nobody has reviewed it for side channels. If you can use `rustls`, use `rustls`.
>
> **沒有經過稽核，請不要拿來保護重要的東西。** 能用 `rustls` 就用 `rustls`。

## Why

It exists for toolchains that have no package manager or can't build the usual crates, such as
[Rattle](https://github.com/anthropics/rattle)'s Rust dialect.

Rattle status: the same source compiles unchanged with Rattle's bootstrap compiler (commit `3237c14`), as an
**unproved** build, and its TLS, HTTP and WebSocket clients worked there against a mock server. Such a build has no
safety guarantees, and without Rattle's optimizer it is far slower than rustc's. The unit tests have only been run
with rustc, which is what we recommend.

## What is in it

| Module | What it does | What it leaves out |
|---|---|---|
| `tls` | TLS 1.3 client: X25519, ChaCha20-Poly1305 | TLS 1.2, AES-GCM, resumption, 0-RTT, client certificates |
| `x509` | Chains to the system's roots; host names, dates, key usage, path length | Revocation (CRL, OCSP), certificate transparency, name constraints (a chain with critical ones is refused, others are ignored) |
| `crypto` | SHA-1, SHA-2, HMAC, HKDF, ChaCha20-Poly1305, X25519; RSA and ECDSA (P-256, P-384) verification | Signing, key generation for anything but X25519 |
| `http` | HTTP/1.1 client: keep-alive pool, chunked bodies, cookies, redirects, time limits | HTTP/2, compression, proxies |
| `ws` | WebSocket client | Extensions such as compression |
| `json` | Parser, writer and a `json!` macro; object keys are sorted | Streaming, derive |
| `regex` | Linear-time matching with captures | Look-around, back-references, Unicode classes |
| `url`, `time` | URLs, forms, RFC 3339 dates | IDNA, time zones other than fixed offsets |
| `cancel` | One handle that wakes sleeping threads and closes their sockets | |

TCP keepalive is missing, since `std` can't set it. Detect a dead peer with a time limit of your own.

## Try it

```sh
cargo run --release --example get -- https://github.com/ 2
cargo test
```

Randomness comes from `/dev/urandom` and root certificates from the usual system bundles, so it needs Linux or macOS.

## Test data

Everything in `testdata/`, private keys included, was generated for the tests. The keys are public, so never use them.

`testdata/` 裡的憑證與私鑰都是為了測試產生的，私鑰等於已公開，絕對不要拿去用。

## License

[MIT](LICENSE)
