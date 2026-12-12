# HPR/IP session gateway

`[[hpr_ip]]` is the router's Enterprise Extender (EE) attachment. This page covers its automatic session gateway mode, the live results, and the next test gates.

- Automatic mode terminates the guest's five UDP priority ports, LDLC adjacency, HPR RTP connections and LU 6.2 session.
- It passes verified session events through the same route selection and `SessionV1` contract used by LLC and MPTN adapters.
- The configured EE-to-EE datagram relay remains a separate supported path.

See [router runtime](router-runtime.md) for the shared discovery and route registry model.

## Current state

| Component | Implemented responsibility | Current limit |
| --- | --- | --- |
| [`ee`](../sna_router/crates/transport-ip-sna/src/ee.rs) and [`auto_hpr_runtime`](../sna_router/crates/snusnu-router/src/auto_hpr_runtime.rs) | Five UDP priority ports per attachment, bounded LDLC/UI decoding, XID3 adjacency, control/user RTP, RouteSetup and FID5 session events | Multiple automatic EE attachments are supported; a two-EE live session is pending |
| [`hpr_shared_local`](../sna_router/crates/snusnu-router/src/hpr_shared_local.rs) | Shares process-long LLC and TCP62 attachments with EE; accepts verified local offers | Peer proof and active session state remain specific to each carrier |
| [`route_registry`](../sna_router/crates/router-core/src/route_registry.rs) and [`hpr_destination_directory`](../sna_router/crates/snusnu-router/src/hpr_destination_directory.rs) | Select unambiguous CP/LU next hops from versioned local and upstream owners | Configured identity hints alone do not create an active LU route |
| [`SessionFabric`](../sna_router/crates/router-core/src/session_fabric.rs) | Bounded LU/CP session selection and event queues | Each ingress and egress adapter must implement its own wire protocol and session lifecycle |
| [`transport-ws`](../sna_router/crates/transport-ws/src) | `SessionV1` BIND, result, information, pacing credit and UNBIND over the concentrator | Go's relay authorizes and forwards the session, but does not convert carriers |

### In-process tests

- The [`session_switch`](../sna_router/crates/snusnu-router/src/session_switch.rs) test drives two EE adapters through BIND/result, bidirectional information, credit and UNBIND. It also withdraws one EE destination and verifies that another pair remains active.
- The local MPTN→EE event-path test checks BIND/result, two-way events, credit and close.
- The EE→MPTN production egress adapter has a separate test with a synthetic TCP62/UDP peer. It verifies BIND/result, normal information in both directions, credit, UNBIND and release of the UDP socket. This exercises real adapter framing and cleanup.

These tests exercise the bounded shared session path. They do not establish live two-guest EE↔EE, MPTN↔EE, or OS/400 MPTN↔EE interoperability; those remain pending.

### Discovery

- The EE adapter validates XID3 CP identity and derives LU reachability from RouteSetup/BIND and other verified control exchange. It does not infer every LU from a CP XID.
- LLC and MPTN adapters keep their own discovery proofs. Replacing or withdrawing one proof updates the shared directory without discarding unrelated attachments.
- A concentrator outage withdraws its remote routes; local attachments keep polling.
- The server's assigned NETID restricts local route **publication upstream**, not routing between local attachments.

## Live evidence, 2026-11-03

1. **EE to embedded APING.** A V5R4 guest connected over EE, sent APINGD through Rust and a `SessionV1` circuit to the concentrator's embedded `SNUSNU.PING` responder, and reported one successful round trip (31 ms).
2. **V5R4 EE → Rust → Go concentrator → Rust → V4R4 LLC2** reached the V4R4 remote Sign On screen. The circuit carried user BIND, information and pacing in both directions. Ending the request closed the upstream circuit, but an earlier LLC native UNBIND response variant made the adapter restart discovery. Later short native UNBIND and source-close fixes were code-gated and exercised in the same-link QA test (item 5).
3. **V4R4 LLC2 → Rust → Go → Rust → V5R4 EE** completed EE external SNASVCMG management, CNOS/BIS, user BIND and first display traffic. At 18:23:36 UTC the V4R4 console displayed the V5R4 remote Sign On. The QA circuit was `b38611ed` (prefix). An earlier positive user BIND response exposed a pacing mode bit that Rust rejected; the corrected parser allowed this session. A later reverse controlled close completed native user UNBIND (item 5).
4. **Without a concentrator:** V4R4 LLC2 → Rust → V5R4 EE reached remote Sign On at 19:16:06 UTC. V5R4 EE → Rust → V4R4 LLC2 reached remote Sign On at 19:32:13 UTC, borrowing an existing verified LLC dialout adjacency. Both show local gateway routing to the first display; local teardown and a two-EE guest bridge need separate live results.
5. **Same-link QA test** on master `ef8c033`:
   - Bob's V5R4 EE session reached Alice's V4R4 Sign On.
   - A controlled Bob `ENDJOB` closed circuit `6ac65e7c` at 19:52:53.851 UTC.
   - Alice returned the same verified LLC carrier (`4`), then initiated a reverse session about 10 ms later without a new XID or SNASVCMG exchange.
   - QA circuit `4c80e742` received a positive BIND response, and Alice displayed Bob's remote Sign On around 19:52:54.
   - Alice's controlled `ENDJOB` closed reverse circuit `4c80e742` at 19:54:12 UTC. Native user UNBIND completed, and the verified LLC adjacency remained available.
   - This proves immediate carrier reuse after Bob's source close and native teardown of the reverse session.
   - The guest also sent idle LLC DISC roughly 32 seconds after the first carrier return, which can limit later reuse.

These are session gateway tests, distinct from the older configured EE UDP relay and the direct [EE lab](ee-lab.md). The [cross-NETID lab](cross-netid-lab.md) records the guest and concentrator setup. Private captures and logs stay outside the repository.

## Next test gates

1. **Teardown and reuse.** Test repeated sessions after the guest's idle LLC DISC, plus remote reset and peer loss. The same-link test verified native user UNBIND on reverse controlled close; other teardown cases need their own live checks.
2. **APING and local EE↔MPTN.** Repeat the embedded APING test after the reverse-path fixes, then test local EE↔MPTN without a concentrator. Check routing among different local NETIDs, route withdrawal, reconnect and duplicate-route ambiguity.
3. **Two EE guests.** Connect two EE guests to different attachments on one router and verify the bounded `SessionEvent` bridge in both directions. Test repeated and overlapping sessions, normal close, and recovery after a guest or concentrator disconnect. The in-process bridge tests pass, but no two-EE live guest result exists yet.
4. **Regression.** Keep the configured EE↔EE relay, native LLC↔LLC and MPTN↔LLC live paths as regression tests. Run the staged-tree CI gate before each commit and push.

## Background

HPR/IP is a native IP DLC: LDLC controls the link while HPR RTP carries session traffic. [RFC 2353](https://www.rfc-editor.org/rfc/rfc2353.html) describes the IP encapsulation, and [IBM's HPR overview](https://www.ibm.com/docs/en/i/7.4.0?topic=performance-communications-optimization-using-high-routing) distinguishes intermediate packet forwarding from APPN session awareness. An HPR LAN attachment still needs a separately tested LAN link/SAP adapter; the direct [HPR LAN capture](hpr-lan-lab.md) does not establish a working LAN↔IP media gateway.
