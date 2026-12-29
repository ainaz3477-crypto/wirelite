# WireLite

[![CI](https://github.com/ainaz3477-crypto/wirelite/actions/workflows/ci.yml/badge.svg)](https://github.com/ainaz3477-crypto/wirelite/actions/workflows/ci.yml)

*Русская версия: [`README-ru.md`](README-ru.md)*

> ## Status: data plane and handshake work over the wire, no daemon yet.
>
> Milestones 1–4 are complete and verified on a VPS testbed (see
> [`docs/ROADMAP.md`](docs/ROADMAP.md)): TUN, encrypted data plane,
> roaming on endpoint change, and a PSK-less Init/Response handshake
> with cookie support under load. You can connect using the
> `handshake_relay` example; there is no daemon (automatic address and
> route configuration) yet — that is milestone 5.
>
> The handshake uses the **standard 2-DH scheme**, like WireGuard.
> The custom 1-DH optimization is **unproven** and deferred to
> milestone 6 as an option — it does not block the current code.
>
> For DPI bypass, use AmneziaWG 3.1: WireLite's obfuscation is
> written and tested, but **is not wired up on the wire** until milestone 8.

A VPN protocol designed for **weak servers** (1 vCPU, no AES-NI/AVX2).

Implementation — Rust, userspace.

## Documentation

| File | Contents |
|---|---|
| [`docs/DESIGN.md`](docs/DESIGN.md) | Vision, architecture, what is done and what is not |
| [`docs/SPEC.md`](docs/SPEC.md) | Packet formats and implementation status |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | Milestone plan and actual progress |
| [`docs/HANDSHAKE.md`](docs/HANDSHAKE.md) | Implemented handshake: schedule, formats, deviations |
| [`docs/AWG-AUDIT.md`](docs/AWG-AUDIT.md) | AmneziaWG 3.x audit: what is covered, where we lag |
| [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | Security boundaries, what we do **not** protect against |
| [`docs/BENCH.md`](docs/BENCH.md) | Measured numbers and their interpretation |

## Crates

```
crates/
  wirelite-crypto/    AEAD (ChaCha20-Poly1305, AES-256-GCM), BLAKE2s, HKDF, X25519, DH cache
  wirelite-proto/     obfuscation: ranges, pseudo-protocol dumps, timers, junk, padding
  wirelite-config/    WireGuard-format config parser
  wirelite-session/   sessions, batching, packet encryption, replay window, roaming
  wirelite-handshake/ handshake: 2-DH, Init/Response, mac1, cookie, timer-driven state machine
  wirelite-tun/       TUN device; examples: tunnel, relay (PSK), and handshake_relay (2-DH)
```

The `wirelite-tun` crate opens `/dev/net/tun` via `ioctl(TUNSETIFF)` and
reads/writes IP packets. Three examples assemble a working path:
`tunnel` — transparent unencrypted TUN ↔ UDP forwarding (milestone 1),
`relay` — AEAD-encrypted with a shared secret from CLI args (milestones 2–3),
`handshake_relay` — full tunnel over the handshake (milestone 4): client
with retries, server with cookies under load and `--peer-key` allowlist,
idle keepalives.

What is still missing: programmatic address and route setup
(via netlink, milestone 5) and a standalone daemon binary —
the interface is configured manually with `ip`.

## Status

Three sections instead of two, because "written" and "working over the wire"
are different things and must not be mixed.

### Working: in code and in live traffic

| Component |
|---|
| TUN device: open, `TUNSETIFF`, read and write IP packets |
| Data plane TUN ↔ UDP, transparent, unencrypted (`tunnel`) |
| Data plane TUN ↔ AEAD ↔ UDP ↔ AEAD ↔ TUN (`relay`) |
| Hardware-selected AEAD: ChaCha20-Poly1305 and AES-256-GCM |
| Transport header: session index, counter, and salt; nonce from header, 16-byte tag |
| Roaming: demux by session index, peer endpoint follows authenticated traffic |
| PSK-less handshake: Init/Response with retries, cookies under load, session keys derived from exchange (`handshake_relay`) |
| Keepalive: empty packet when idle, keeps NAT open and completes roaming for moved clients |
| 64-counter replay window, rejection on counter exhaustion |
| Full packet size validation, dropping random internet junk |
| Config parser validating keys, CIDR, and MTU |

### Written, but not wired up on the wire

This code is covered by tests, but `Session` does not call it, so none of
it leaves the host.

| Component | Where it plugs in |
|---|---|
| Obfuscation sizes and ranges | milestone 8 (after daemon, DH cache, and batching) |
| Pseudo-protocol dumps (QUIC/DNS/TLS) | same |
| Timer randomization | same |
| Junk packets and trailer | same |
| Header rewriting (`rewrite_header`) | same |
| Size-class padding | wired into `Session` |
| DH-less rekey KDF | not yet called from session |

**Consequence.** Claims of "AmneziaWG 3.1 obfuscation parity" apply to
code that does not yet go on the wire. WireLite does not currently work
as a DPI-bypass VPN: there is no on-wire obfuscation.

### Not done

| Component | Notes |
|---|---|
| Session rekey policy | `needs_rekey` exists, nothing polls it; counter hits `MAX_SEND_COUNTER` and returns an error |
| Address and route setup | done manually via `ip` (milestone 5: netlink) |
| Daemon binary | examples used instead (milestone 5) |
| Probabilistic padding | currently deterministic by size |
| Header Protection | layer above the plaintext header |
| DPI emulator | without it, bypass claims mean nothing |

166 `#[test]` functions (plus doctests): 155 cross-platform and 11
Linux-only in `wirelite-tun`; clippy is clean on two platforms (Windows
host and Linux cross-check). The handshake and data plane were additionally
tested on a VPS testbed between two network namespaces — reports are in
`notes/`.

### Rough timeline expectations

| Component | Estimate |
|---|---|
| Milestone 5: netlink, `DNS`/`Table`/`PostUp` in configs, daemon | days; largest remaining piece |
| Milestone 6: DH cache in handshake on top of 2-DH | days; scheme needs equivalence proof |
| Header Protection | days, layer above the plaintext header |
| Probabilistic padding | day |

## Key Optimizations for Weak Servers

Measured on the test machine (x86-64, no ADX). The "1 X25519" figures
are measurements of the 1-DH scheme; the implemented handshake (milestone 4)
uses standard 2-DH, and the DH cache plugs in during milestone 6 once verified:

| Optimization | Before | After | Gain |
|---|---|---|---|
| Handshake, home PC (2 cores) | 362 µs (2 X25519) | 179 µs (1 X25519) | **50.4%** |
| Handshake, VPS (1 vCPU) | 302 µs | 158 µs | **47.6%** |
| Rekey on VPS | 152,140 ns (X25519) | 774 ns (KDF) | **196×** |

1. **Static DH cache.** `X25519(server_static, peer_static)` is computed
   once when a peer is added. Cache read takes 0.58 ns.

2. **DH-less rekey.** A new key is derived from the current chain via KDF.

3. **Batching and in-place encryption.** `BatchBuffer` holds 32 slots and
   is reused across packets. No batched syscalls (`sendmmsg`/`recvmmsg`) yet —
   examples send one packet per syscall, so the batching effect is **unmeasured**.

4. **Hardware-selected AEAD.** ChaCha20-Poly1305 by default, AES-256-GCM
   when the CPU supports AES-NI and PCLMULQDQ. On VPS: 18 vs 33 MiB/s
   on 1280-byte packets.

### Honest caveat

What becomes twice as cheap is the **handshake**, not the connection. On a
profile with rare reconnects (10 clients, reconnect every 10 minutes), this
difference is invisible in throughput. The gain matters with frequently
reconnecting clients and on 1 vCPU with 100+ peers.
See [`docs/BENCH.md`](docs/BENCH.md) §4 for details.

Measured on two platforms, including a real 1-core VPS. Not measured:
CPUs without AES-NI, weak ARM, end-to-end throughput, and behavior under DPI.

## Comparison with AmneziaWG

An earlier analysis claimed our obfuscation approach was better. **That was
wrong.** AWG 2.0/3.0/3.1 closed most of what were considered gaps.

Current state:

| AWG 3.x mechanism | WireLite |
|---|---|
| Random per-packet header from range | **yes**, ranges (in `wirelite-proto`, not yet on wire) |
| Pseudo-protocol packets (CPS) | **yes**, QUIC/DNS/TLS (in `wirelite-proto`, not yet on wire) |
| Timer randomization from ranges | **yes** |
| Header Protection | no |
| Cookie mechanism | **yes** in handshake: `mac2`, `CookieReply`, `--under-load` (`DisableCookies` in milestone 5/8) |
| Probabilistic padding | no, deterministic size-class only |

Parity in `wirelite-proto` on the first three (not yet wired on the wire),
cookie support in the handshake, and behind on Header Protection and
probabilistic padding. Full breakdown with dates and commit links in
[`docs/AWG-AUDIT.md`](docs/AWG-AUDIT.md).

Work order is fixed: **tests → optimization → obfuscation.**

## Building

Requires Rust 1.75+.

```sh
cargo build
cargo test
cargo bench
```

Benchmarks must be run **on the target platform**. The figures in
[`docs/BENCH.md`](docs/BENCH.md) were recorded on a machine with AES-NI,
which is the opposite of a weak server: AEAD selection there gives results
that do not transfer to the target hardware.

## License

MIT.

## Unverified Assumptions

What remains unproven and what it means for users.

| Assumption | Status | Consequence |
|---|---|---|
| 1-DH handshake scheme has equivalent security | **unproven** | Implemented handshake is standard 2-DH; 1-DH is deferred to milestone 6 and does not block |
| ChaCha20 wins on servers without AES-NI | **unverified** | Both measured platforms have AES-NI; results may flip on target hardware |
| Ascon-128a is worth considering | **unmeasured** | Primitive choice was made without measuring this candidate |
| Obfuscation bypasses DPI | **unverified** | Testbed was outside a censored network |
| Batching yields a win on 1 vCPU | **unmeasured** | Buffers exist, but examples send one packet per syscall |
| Padding does not statistically leak the protocol | **unverified** | No DPI emulator |
| On-wire obfuscation helps at all | **no** | Obfuscation code is not called from `Session` |

What is verified: 166 `#[test]` functions (155 cross-platform + 11
Linux-only in `wirelite-tun`), clean clippy on two platforms, building on
1 vCPU, and most importantly — handshake and data plane over the wire
between two network namespaces (`veth`) on a VPS: PSK-less key exchange,
cookies under load, roaming with recovery via keepalive (reports in
`notes/`).

Known fundamental limitation: padding does not eliminate payload length
leakage via traffic volume. It aligns packet size distribution with typical
HTTPS, and that is all. Traffic volume still reveals whether an application
sends many small messages or fewer large ones.

## What's Next

Milestones 1–4 are done and verified over the wire. Next is **milestone 5**:
netlink (programmatic address and route setup), `DNS`/`Table`/`PostUp` in
configs (`Address` is already supported), and a daemon. After that, the VPN
connects on its own without manual flags or manual interface configuration.

Verifying DPI bypass requires either a testbed inside a censored network
or a custom DPI emulator. The second option is more practical and better
for demonstration: it lets you measure how traffic statistics change with
obfuscation enabled vs disabled (milestone 8).
