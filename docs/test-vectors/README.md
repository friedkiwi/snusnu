# Shared protocol evidence

This directory records safe, trace-backed cross-language evidence. Private raw captures and application data stay outside the repository. The versioned WebSocket schema is in [`proto/`](../../proto/); Go and Rust protocol tests live beside their implementations.

## Captured vectors

- [V4R4 APING application records](aping-v4r4.md): decoded version, echo, and no-echo records from the guest lab. The Go APING package and concentrator circuit tests use those shapes.
- [SessionV1 LLC APING session](session_v1_llc_aping.txt) and [SessionV1 LLC SNASVCMG session](session_v1_llc_snasvcmg.txt): whole session circuits to `SNUSNU.PING` as the LLC carrier relays them, pacing indicators and credits included.
  - The Go concentrator test replays them event for event.
  - The Rust `session_pacing` tests check that the carrier maps every event so.
  - The APING BIND prefix and Attach are from a live V5R4 LLC session; the rest follows the captured shapes.
