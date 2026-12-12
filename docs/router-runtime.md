# Standalone Rust routing runtime

This page describes how the Rust router, `snusnu-router`, is structured, which carrier combinations it routes, and what has been verified live. For configuration keys see [router configuration](router-config.md).

In automatic mode, [`--config`](router-config.md) starts LLC2, MPTN (AnyNet TCP62) and HPR/IP (Enterprise Extender) attachments and an optional concentrator connection.

- LLC and MPTN can route locally without Go; the HPR/IP session runtime also has a standalone path.
- The configured EE-to-EE datagram relay remains available as a separate mode.
- The WebSocket hop supports a native DLC circuit and a carrier-neutral LU session circuit, described in the [WebSocket protocol](websocket-protocol.md).

## Three separate jobs

| Job | Owns | Examples |
| --- | --- | --- |
| I/O endpoint | Local interface or socket, framing and receive/send lifecycle | Linux AF_PACKET, TCP/UDP sockets, optional WebSocket peer |
| Protocol adapter | Wire framing, discovery proof, link/session state and teardown | LLC2 XID/PIU, HPR/IP LDLC/RTP/FID5, MPTN TCP62 management and LU6.2 |
| Shared route registry | Current CP/LU ownership and next-hop selection | Local LLC, MPTN and EE attachments; upstream directory as another origin |
| Session converter | Maps a verified LU session onto its selected carrier | LLC2 PIUs, TCP62 records, HPR RTP messages, WebSocket `SessionV1` |

- An endpoint is not itself a route, and an arbitrary byte string is not a common protocol.
- Each adapter validates its own discovery evidence, then replaces its owner snapshot in [`RouteRegistry`](../sna_router/crates/router-core/src/route_registry.rs).
- The registry holds a network-qualified CP or LU and the attachment to contact. It does not own the carrier's wire correlators or sockets.
- A new session selects one unambiguous next hop and validates its route lease before use.
- Each adapter owns its local timers and protocol acknowledgements. The session bridge owns the binding, failure propagation, queue limits and pressure between legs.

### Discovery

- **LLC:** discovery starts when a dialout guest sends XID to a local proxy MAC. The adapter verifies the peer CP from XID3, tracks its attachment association, publishes the CP name as an LU 6.2 location, and learns other LU reachability from later management/session evidence. A passive LLC guest that never dials out cannot be discovered.
- **MPTN:** validates TCP62 management/BIND and associates learned LUs with the peer CP. Confirmed shared transport loss withdraws that attachment's proof.
- **EE:** validates its XID3 CP and RouteSetup/BIND evidence before making a user LU reachable.
- Configured names are hints, not live proof.
- Replacing or withdrawing an attachment invalidates stale route leases. Duplicate identities on different attachments are withheld as ambiguous.
- A concentrator connection contributes its authorized directory and managed MAC bindings. Its assigned NETID limits **upstream publication**, not local route selection.

### Carrier events

- Native LLC2 events: `Type1(XID|TEST, bytes)`, `Connected`, `Piu(bytes)`, `Closed`, `Reset`. Commands: send Type 1 traffic, open/close the link, send a PIU, change receive-busy state. The event identity includes local endpoint, peer MAC and SAP pair.
- Do not call HPR NLPs or AnyNet MPTN records `Piu` merely to fit this interface.
- EE's event stream must distinguish LDLC control and UI HPR NLP.
- AnyNet's must distinguish MPTN connect/BIND, normal/expedited data, UNBIND and keepalive.

## Route compatibility

| Ingress ↔ egress | Required route behavior | Initial status |
| --- | --- | --- |
| Native LLC2 ↔ native LLC2 | Relay Type 1 and PIU events while terminating LLC2 independently | Configured multi-peer runtime; V4R4 pass-through completed through `--config` |
| Native LLC2 ↔ MPTN | Translate one verified LU6.2 session between native PIUs and TCP62 records | Both initiation directions reached remote Sign On through the concentrator and through one standalone router on 2026-11-03. Teardown gaps remain. |
| MPTN ↔ MPTN | Configured TCP62 relay or local LU6.2 session bridge | V5R4 AnyNet pass-through and live idle keepalive completed through the relay. The automatic local bridge now has BIND/data/credit/UNBIND and lease-cleanup tests; a two-guest live test is pending. |
| HPR/IP ↔ HPR/IP (EE) | Configured UDP relay or terminated LU6.2 session bridge | Configured relay completed V5R4 pass-through. The in-process bridge covers BIND/result, two-way information, credit, UNBIND and selective link loss; a two-EE live guest session is pending. |
| HPR/IP ↔ native HPR LAN | Possible HPR media conversion with per-leg XID/link state and both LAN SAP paths | Separate direct V5R4 captures and a typed LAN port prototype; mixed-link activation unverified |
| HPR/IP ↔ legacy LLC2 APPC | Terminate EE adjacency/RTP and translate verified LU6.2 sessions | Both initiation directions reached remote Sign On through the concentrator and through one standalone router on 2026-11-03. A controlled QA reverse close completed native user UNBIND and retained the LLC adjacency; other teardown and concurrency scenarios remain under test. |
| Native LLC2 ↔ WebSocket ↔ native LLC2 | Transport a versioned logical circuit between Rust routers; each router owns its local LLC2 state | Working V4R4 pass-through, including Go QA concentrator; multi-circuit hub has mock-server tests |

- The loader rejects unsupported or ambiguous **explicit** routes; automatic mode resolves from live discovery.
- Local route selectors differ: LLC uses endpoint/MAC/SAP, MPTN uses a validated session destination and peer association, and HPR/IP uses IP/SAP/TG link identity. MPTN correlators identify live sessions, not static routes.
- Exported reachability uses network-qualified [CP or LU identities](os400-sna-names.md) and does not publish local selectors.
- A configured conversion must state its protocol and supported session scope. Conversion cannot be done by forwarding raw PIU bytes into another wire format.
- Explicit `[[route]]` definitions remain useful for fixed pairs and constrained converters. With no explicit route, automatic mode selects from the live directory, including a concentrator hop when configured.
- A cold destination LU is not assigned to a sole LLC peer when another verified local CP in that NETID could host it.
- The HPR runtime accepts multiple EE attachments and uses bounded per-session event bridges. The bridge is code-tested, but a live two-EE guest session has not yet passed. It is not an arbitrary multi-peer APPN network node.
- A future HPR/IP/native HPR LAN adapter needs its own tested SAP and link activation.

## Implementation status and next protocol work

1. **Local runtime and discovery:** [`AutoLocalSessionRunner`](../sna_router/crates/snusnu-router/src/auto_runtime.rs) owns process-long LLC and TCP62 attachments. Their protocol-specific proof feeds one [`AutomaticFabric`](../sna_router/crates/snusnu-router/src/routing.rs) registry. EE uses that owner through [`HprSharedLocal`](../sna_router/crates/snusnu-router/src/hpr_shared_local.rs) and adds its verified destinations. A lost WebSocket connection withdraws upstream routes; local discovery stays available. The fixed `--lab-link` and `--local-link` modes remain available.
2. **Remote hop:** `transport-ws` and Go carry native DLC circuits and `SessionV1` LU session events. Go forwards circuit events and authorizes route references without knowing whether the endpoint is LLC, MPTN or EE. The Rust hub exports local CP/LU proof only in its concentrator-assigned NETID. Managed MAC bindings are server-owned and separate from route exports.
3. **MPTN gateway:** bounded TCP/UDP 397 codecs and native LU6.2 conversion are implemented for IBM AnyNet peers.
   - 2026-11-03, [cross-NETID lab](cross-netid-lab.md): V5R4 TCP62 reached V4R4 remote Sign On over two Rust routers and Go.
   - 19:07:34 UTC: V5R4 TCP62 → standalone Rust → V4R4 LLC2 reached remote Sign On. 19:11 UTC: the reverse, local LLC2 → TCP62, passed.
   - The automatic runner leased a unique verified LLC dialout CP and registered the exact destination LU only after a positive BIND. Its lease returns the LLC association to discovery after the session.
   - Still to verify: a live local MPTN↔MPTN bridge, general native address selection, concurrent sessions, clean teardown, and live OS/400 UDP `0x83` interoperability.
4. **EE gateway:** the automatic HPR/IP listener terminates LDLC, control/user RTP, route setup and a user LU6.2 session. On 2026-11-03:
   - V5R4 EE reached the Go embedded APING responder and V4R4 Sign On through EE → Rust → Go → Rust → LLC2.
   - 18:23:36 UTC: V4R4 LLC2 reached V5R4 remote Sign On through the reverse concentrator path.
   - Without a concentrator: V4R4 LLC2 → V5R4 EE reached Sign On at 19:16:06 UTC, and V5R4 EE → V4R4 LLC2 passed at 19:32:13 UTC using a borrowed verified LLC dialout adjacency.
   - A controlled source close later returned the same LLC carrier and allowed a reverse QA session about 10 ms later without new XID or management; that session reached Sign On. Alice's subsequent controlled close completed native user UNBIND, and the verified LLC adjacency remained available.
   - Still to test: reuse after the guest's idle DISC; a two-EE live guest test (multiple EE attachments now share one local runner and exchange bounded `SessionEvent` traffic).
   - The separate configured EE↔EE UDP relay has also completed a V5R4 pass-through. The [HPR/IP gateway record](hpr-gateway.md) details the tested paths and remaining limits.

**EE↔MPTN:** the EE→MPTN production egress adapter passed an in-process test against a synthetic TCP62/UDP peer, covering BIND/result, bidirectional normal information, credit, UNBIND and UDP socket release. The MPTN→EE event path has a focused test. Neither direction has a live OS/400 two-peer result.

**V4R4 trace:** the direct trace continues from a user BIND and FMH-5 Attach to an 82-byte GDS X'12A0' record. Its header matches the 5250 startup record in [IBM-authored RFC 2877 §9](https://www.rfc-editor.org/rfc/rfc2877.html#section-9). It is application data, not an APPC Attach acknowledgment; that RFC assigns no meaning to the observed `I903` response code. The Rust parser correlates the record for diagnostics only. A native router must forward the Attach to an actual destination LU/transaction program and let that application produce the status record.

**Baselines:** the V5R4 lab guests completed a direct AnyNet session, a direct EE session, and an EE session through the Rust relay. The V4R4 LLC2 pass-through remains the native DLC interoperability baseline.

Protocol background: [RFC 2353, APPN/HPR in IP Networks](https://www.rfc-editor.org/rfc/rfc2353.html); [IBM-authored TCP62 Internet-Draft](https://datatracker.ietf.org/doc/html/draft-ietf-tn3270e-tcp62-00); [IBM System i EE configuration](https://www.ibm.com/support/pages/configuring-ee-enterprise-extender-between-two-ibm-system-i-systems). The EE-to-HPR-LAN media adapter is an inference pending captures, not an interoperability claim.
