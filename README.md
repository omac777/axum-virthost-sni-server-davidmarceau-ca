# axum-virthost-sni-server-davidmarceau-ca

An HTTPS-only static file server for `davidmarceau.ca`, written in Rust with
Axum. It terminates TLS itself on port 443 with rustls, selects the serving
certificate per-connection using SNI, and routes by `Host` header to one of two
document roots.

There is no reverse proxy in front of it and no directory listing: a path that
does not resolve to a file returns `404`.

## Behaviour

| Concern | Behaviour |
| --- | --- |
| Listen | `[::]:443`, dual stack, IPv4-mapped IPv6 on Linux |
| TLS | rustls, ALPN `h2` then `http/1.1`, SNI-based certificate selection |
| Cleartext on 443 | Refused outright, never served |
| Routing | `Host` containing `davidmarceau` → site root, anything else → fallback root |
| Unknown paths | `404`, no directory listing |
| HSTS | `max-age=31536000; includeSubDomains; preload` |
| Precompressed | serves `.gz` / `.br` variants when present |
| Load shedding | caps concurrent connections and in-flight requests, then refuses |
| Stalled clients | handshake, header-read and first-request timeouts reclaim slots |

The limits are intentionally small because this runs on a single-board class
machine: 50 raw TCP connections, 50 in-flight requests, 10 s TLS handshake,
30 s header read, 15 s first request. A connection that opens a socket and says
nothing cannot hold a slot past the first-request timeout.

## This host has two jobs

The board serving this site is not a dedicated web server. It also runs a
`kojid` daemon as a build agent in Fedora's RISC-V Koji infrastructure, so it
alternates between compiling packages and answering HTTP, and the two workloads
share the same RAM, CPU and process budget.

That shared duty shapes the deployment, and it is worth understanding before
raising any of the ceilings:

* **Memory is capped by percentage, not by megabytes.** The unit sets
  `MemoryHigh=60%` and `MemoryMax=70%`. A percentage keeps the reservation
  correct if the board gains RAM, and it always leaves headroom for a running
  build root. A fixed megabyte number silently becomes wrong when the board
  gains RAM or when a build needs more room than was reserved.
* **`TasksMax=200` is deliberately tight**, because a Koji build forks many
  compiler and linker processes and they need the thread budget more than a
  static file server does.
* **The connection and request caps above exist for the same reason.** Serving
  `davidmarceau.ca` is latency-tolerant; a build that gets OOM-killed wastes
  hours of RISC-V compile time. Shedding load is the correct trade.
* **`After=kojid.service`** in the unit is not a dependency, only an ordering
  hint. If `kojid` is stopped for maintenance the site keeps serving, and if
  this unit is stopped `kojid` is unaffected. Neither can take the other down.
* **The idle-timeout reapers matter more here than on a busy host.** A stalled
  connection holding a slot is a slot the web server cannot use, and the machine
  has no spare capacity to absorb that while a build is running.

Traffic is light by design, and the failure mode to protect against is a web
workload starving a build, not the reverse.

## Layout

Paths are compiled in as constants near the top of `src/main.rs`:

* `CERT_DAVIDMARCEAU` / `KEY_DAVIDMARCEAU` the certificate and key
* `STATIC_ROOT_DAVIDMARCEAU` the document root for `davidmarceau.ca`
* `STATIC_ROOT_DEFAULT` the fallback root for unmatched `Host` values

The static content and the TLS certificate live **outside** this repository on
purpose. Only the server source is published here, so neither the site files nor
any key material can be committed by accident. Adjust the constants for a
different machine.

## Build and deploy

The binary target is deliberately named

```
axum-virthost-sni-server-davidmarceau-ca-bin-build-wip
```

and it is the only target (`autobins = false`). Any build, with any flags, can
therefore only ever write the `-bin-build-wip` path. The name systemd actually
runs is produced by an explicit rename in the deploy script, so building can
never overwrite the live binary and a failed build leaves the running site
untouched.

`housekeepWebServer.sh` is the whole deploy path:

1. delete any stale `-bin-build-wip` artifact, so an old one can never be promoted
2. build, while the old binary is still serving traffic
3. `test -x` the new artifact, exit before touching anything if the build failed
4. copy the live binary to `...previous` as a one-`mv` rollback
5. `mv` the wip artifact onto the live path
6. relabel with SELinux (`semanage fcontext` + `restorecon -F`)
7. reload systemd, restart the unit, print status

```sh
./housekeepWebServer.sh
```

Rollback is the reverse move:

```sh
mv target/release/axum-virthost-sni-server-davidmarceau-ca.previous \
   target/release/axum-virthost-sni-server-davidmarceau-ca
sudo systemctl restart axum-virthost-sni-davidmarceau-ca-static.service
```

`axum-virthost-sni-davidmarceau-ca-static.service` is the unit, installed to
`/etc/systemd/system/`. It runs as an unprivileged user and takes
`CAP_NET_BIND_SERVICE` to bind 443, with `MemoryMax`, `TasksMax` and
`LimitNOFILE` ceilings, plus `PrivateTmp`.

## Tests

```sh
cargo +nightly test --release -- --test-threads=1
```

Ten tests cover the acceptor's slot accounting, saturation behaviour, SNI
resolution, and the two timeout reapers, including the requirement that
cleartext HTTP on the TLS port is never served.

Four tests need a local TLS fixture, which is not committed. Generate one:

```sh
mkdir -p test-assets
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout test-assets/localhost-key.pem \
  -out test-assets/localhost-cert.pem \
  -days 3650 -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost"
```

Without it those four tests print a `SKIP` line and pass, so a fresh clone stays
green. Regenerate them before trusting the TLS paths in a change.

## License

Dual-licensed the same way as the Rust toolchain and Axum:

> Licensed under either of
>
> * Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
>   <http://www.apache.org/licenses/LICENSE-2.0>)
> * MIT license ([LICENSE-MIT](LICENSE-MIT) or
>   <http://opensource.org/licenses/MIT>)
>
> at your option.

[COPYRIGHT](COPYRIGHT) records the upstream dependency licenses, which are
preserved.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the Apache-2.0 license,
shall be dual licensed as above, without any additional terms or conditions.

## Notes

* `.gitignore` excludes `target/`, any `static*` tree, logs, editor backups, and
  every certificate or key extension, so `.pem`, `.key` and `.crt` cannot be
  staged even by an explicit `git add -f` of a stray file elsewhere in the tree.
* Hidden files remain reachable by exact name and are simply not linked; no
  directory is listable.
* No third party telemetry or analytics is served by this code.
