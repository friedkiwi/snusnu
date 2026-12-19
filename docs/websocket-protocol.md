# Rust router ↔ Go concentrator WebSocket protocol

This page specifies the WebSocket protocol between a Rust router and the Go concentrator. The protobuf messages are in [`snusnu_ws_v1.proto`](../proto/snusnu_ws_v1.proto) and the [route schema](../proto/snusnu_routes_v1.proto).

- The WebSocket is an optional route hop. A Rust router can still route between local endpoints without Go.
- On a remote route, Go authenticates routers, distributes SNA CP/LU reachability, pairs circuits, and forwards bounded circuit events without parsing their SNA payloads.
- The same hub exposes an embedded APING endpoint that does parse its own traffic.
- Go and Rust both implement the protocol; a two-V4R4 guest pass-through through Go has completed.

## Connection

1. **Upgrade.** Rust opens `wss://<concentrator>/router/v1/ws` with `Authorization: Bearer <router credential>` and requests `Sec-WebSocket-Protocol: snusnu.v1` or `snusnu.v2`.
   - The bundled router also sends `X-Snusnu-Software-Name: sna_router` and `X-Snusnu-Software-Version` with its Cargo package version. Other clients should send their own name and version in these headers. Clients without either header are still accepted and appear as `unknown`; a partial or malformed identity is rejected.
   - Go authenticates the token to its server-owned router UUID **before** the upgrade and selects the offered subprotocol.
   - `snusnu.v2` requires a source LU route reference on each open; v1 native CP opens omit it.
   - The token never appears in the URL, the subprotocol value, or application messages. [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html) permits authentication headers and defines subprotocol selection; [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750.html) defines bearer header use.
2. **Welcome.** Go's first application message is `RouterWelcome`: router UUID, owner-selected display name, owner-assigned NETID, a fresh server-generated 16-byte connection epoch, and limits (`max_message_bytes`, `max_circuits`, `max_information_bytes` and `max_circuit_window_bytes`; see [Limits](#limits-applied-by-go)).
   - **Update notice.** For `sna_router` only, an older allowed version gets `SoftwareUpdateAvailable.latest_version` in the welcome, and the router logs a warning. A newer version is accepted without a notice. A Go test keeps the concentrator's compiled latest version in sync with the router Cargo manifest. Server code defines a minimum and an exact-version blacklist for `sna_router`; third-party names get no first-party update notice or version restriction.
   - Go logs every client's reported name and version, third-party clients included, and shows them on the admin router sessions page.
   - Rust logs the assigned UUID, display name and NETID but cannot set them. The server fences any older WebSocket using that UUID and drops each advertisement outside the assigned NETID, noting it in the router log; the connection stays up.
   - If the owner renames an active router, Go sends `RouterIdentityUpdate` with the new display name; a reconnect always gets the latest name in `RouterWelcome`.
3. **Routes.** Rust sends a complete `RouteSnapshot` echoing the server epoch, revision 1. Go stamps the authenticated router UUID, filters each recipient's view and sends `OriginRouteSnapshot`/`OriginWithdraw`.
   - Later changes are complete atomic snapshots with increasing revisions. Go rejects an epoch mismatch or stale revision.
   - Go applies at most one snapshot per second per router. A snapshot that arrives sooner waits, replacing any snapshot already waiting, and is applied when the second has passed. A fast publisher is coalesced, not disconnected.

### Managed CP bindings

Managed virtual LLC addresses are a separate server-owned address book, described in [virtual-llc-mac.md](virtual-llc-mac.md). A Rust `RouteSnapshot` and `RouteExport` stay MAC-free.

- **Snapshots.** For every authorized recipient, Go sends `ManagedCpBindingSnapshot` (schema version 2) alongside or after the server-stamped reachability view. Each revision is a full replacement scoped to the recipient's current connection epoch, with increasing revision. An empty revision withdraws all bindings from that view.
- **Parts.** A revision that does not fit one message is split. Every part repeats `schema_version`, `recipient_epoch` and `revision`; `part` counts 0, 1, 2, … in order; only the last part has `complete = true`. The recipient accumulates the parts and applies the set atomically on the complete part. An out-of-order part, a different revision or a new connection discards an unfinished accumulation.
- **No partial revisions.** If one part is withheld because authorization changed after it was queued, the rest of that revision is withheld too and a new revision follows.
- **Binding contents.** The durable CP address-book UUID, qualified CP, six-byte `02:53:4E` local MAC and up to 64 currently authorized route references. LUs get no separate MAC and use their hosting CP's link address.
- **Use.** A router uses the bindings only for LLC endpoints it configures; one without LLC ports ignores them.
- **Who gets which.** A recipient gets only bindings it can use: those of other owners that have at least one connected, published router the recipient may reach, its own owner's CPs that another of the owner's routers advertises and the recipient does not, plus `SNUSNU.SVC`. Go sends none to IP-only recipients, for an owner blocked by either side (including a block still being committed), or for an owner with no live router.
- **Trust.** The managed prefix validates a server-issued local address; it does not authenticate Go. TLS server authentication and the router bearer credential remain the trust boundary.
- **Withdrawal.** An offline or withdrawn CP route of another owner removes its live candidates but keeps the binding while another router of that owner is live, so an LLC peer can dial out and identify itself. A same-owner binding goes with its last candidate. A router opens a circuit only after a live candidate route exists. Pausing all of an owner's routers or changing authorization withdraws that owner's binding from the recipient.
- **Concentrator CP.** `02:53:4E:FF:FF:FF` is reserved for the concentrator's own `SNUSNU.SVC` CP, which publishes `SNUSNU.PING` as a hosted LU 6.2 service.

### Node probes

Go's `node-reachability` task asks each router whether the node behind each of its CP routes is up. The answer feeds the directory's status column.

1. Go sends `NodeProbe(probe_id, target)`, where `target` is a live CP route of that router.
2. The router answers `NodeProbeResult(probe_id, reachability, rtt_micros)`:

| `reachability` | Meaning |
| --- | --- |
| `LINK_ACTIVE` | An LLC2 link to the node is connected, or the node is the guest of an active EE link. |
| `ANSWERED` | The node answered an LLC TEST command (SAP `04`, poll bit); `rtt_micros` is the round trip. |
| `NO_ANSWER` | No link, and no TEST response within 6 seconds (three commands, 2 seconds apart). |
| `UNSPECIFIED` | The router cannot probe this route: not an automatic LLC or EE attachment, not its route, or a probe of that node is already running. |

- EE attachments answer from their own link state: an EE link checks its guest with LDLC TEST every 10 seconds and withdraws the guest's routes when it stops answering, so a published EE guest is up.
- Only automatic-mode LLC attachments send a TEST for the probe. The TEST goes from the attachment's own proxy MAC, which the guest never links to, so it does not disturb a link.
- A router that predates `NodeProbe` ignores it. Go waits 15 seconds, then records nothing: no answer means unknown, never down.
- Go matches results to its own outstanding probes and ignores late or unknown ones.

### Registered LUs

An APPN end node registers its LUs with `SNUSNU.SVC` on its CP-CP session. Go passes them to the end node's router, which publishes them.

1. Go accepts a registration only on a CP-CP session whose BIND names the guest's verified CP, and only for LUs in that CP's NETID. At most 256 LUs per CP and 2048 per router.
2. Go sends the router `RegisteredLuSnapshot(recipient_epoch, revision, control_points)`: for each CP, its registered LUs. Each snapshot is a full replacement with an increasing revision; an empty one withdraws all. Go sends a new one after each Register, Delete or end of a CP-CP session. A Delete of the end node's CP entry withdraws all its LUs; the end of either CP-CP session of the pair withdraws them too.
3. The router adds each LU as an LU 6.2 route hosted by its CP, on the attachment where it verifies that CP now, and publishes it in its next `RouteSnapshot`. A CP it does not verify adds nothing.
4. The router accepts an open for such a route like one for an LU it learned from a BIND.

- A router drops its registered LUs when the connection ends; the CP-CP sessions ended with it.
- A withdrawal removes directory entries only, as in APPN (SC30-3422 2.8.5.10): LU-LU sessions already bound to the LU continue. New searches and opens for it fail. See [LU route withdrawal](route-advertisements.md#lu-route-withdrawal).
- The router treats an invalid snapshot (bad name, LU outside its CP's NETID, over 4096 LUs) as empty: it withdraws all its registered LUs.
- A router that predates `RegisteredLuSnapshot` ignores it. Its end nodes' registered LUs then stay out of the directory, so no search finds an LU its router would refuse. The exception is an end node on a native circuit to `SNUSNU.SVC`: Go binds its registered LUs on that circuit, with no route.

### LUs seen behind a network node

A router learns an LU from a validated BIND its member node sends. When the member is an APPN network node, such an LU sits behind it. Go adds sightings from searches.

1. When a Locate through the network node's CP-CP sessions answers Found, and the LU, its owning CP and every route hop are in the network node's NETID, Go sends the router `LuSighting(recipient_epoch, hosting_cp, lu, owning_cp)`. `owning_cp` may be unset.
2. Go repeats the search hourly for each LU the router publishes under the network node's CP, at most 64 per network node per run.
3. The router treats a sighting like a BIND naming the LU from that CP: it learns the LU or refreshes its last sighting, if the CP is live on one of its attachments and the LU is in that CP's NETID. Otherwise it ignores the sighting. At most 64 LUs per CP.
4. The router withdraws a learned LU after `[learned_lus] expiry_days` (default 7) without a BIND or sighting. Configured LUs and the CP's own name never expire.

- A router that predates `LuSighting` ignores it. Its learned LUs then stay until the link or CP goes.

### Framing

- One `WsEnvelope` protobuf is one **binary WebSocket message**. There is no second length prefix, no text message and no per-event sequence number.
- WebSocket supplies message boundaries and connection order; Go must keep FIFO per circuit when forwarding between two sockets.
- WebSocket Ping/Pong checks liveness.
- Circuits are never resumed or replayed after a connection loss. [RFC 6455, sections 5.4–5.5](https://www.rfc-editor.org/rfc/rfc6455.html)

## Circuit lifecycle

| Step | Message | Action |
| --- | --- | --- |
| 1 | `OpenRequest(request_id, RouteReference, initial receive allowance)` | Source Rust asks Go to reach a currently advertised CP/LU route. |
| 2 | `IncomingOpen(circuit_id, source_router_id, target, source allowance)` | Go validates source permission and current target, allocates a fresh 16-byte circuit ID, and offers it to the owning Rust router or its local service endpoint. In v2, the validated source LU reference is forwarded. |
| 3 | `OpenDecision(accept/reject, target receive allowance)` | Target rechecks its route, local readiness and conversion ability. |
| 4 | `OpenResult` to source; `OpenReady` to target | Go binds exactly two authenticated connections. Each side may send circuit events after its positive confirmation. |
| 5 | `CircuitEvent`, `CircuitCredit` | Go relays to the other bound router, checks sender and credit, and maintains bounded queues. |
| 6 | `CircuitClose` or `CircuitReset` | Close is a full, orderly close of the whole circuit in both directions after the sender's earlier events; afterwards neither side sends anything for that circuit ID. Reset aborts and discards queued events. Either router or Go can reset. |

Late and unexpected messages:

- **Closed circuits.** Messages for a circuit closed or reset recently can still be in flight. Go keeps closed circuit IDs for 60 seconds and ignores late messages for them.
- **Unknown circuits.** A message for a circuit ID Go no longer knows, a pending circuit or another router's circuit is ignored with a rate-limited log and does not end the connection. Only a malformed circuit ID ends it.
- **Stale accept.** A target that accepts an open after the route or authorization changed gets `CircuitReset(ROUTE_GONE)`; the source gets `OpenResult(ROUTE_GONE)`.
- **Bad allowance.** An acceptance with an allowance of 0 or above `max_circuit_window_bytes` is answered with `OPEN_FAILURE_PROTOCOL` and `RESET_REASON_PROTOCOL`.
- **Malformed event.** On an open circuit, it resets that circuit with `RESET_REASON_PROTOCOL`.
- **Unknown body.** An envelope with no known body is ignored for forward compatibility. A known server-to-router message sent by a router is a protocol violation.

### Native DLC/PIU profile

- The route advertisement contains only the SNA resource identity. `OpenRequest` names the target route handle and makes no claim about the target's local encapsulation.
- The default circuit event profile is the native DLC/PIU representation: structured XID/TEST command or response with P/F and SAPs, a link-ready event, and the opaque SNA information field accepted from an LLC2 I frame. Existing LLC routes use it.
- MAC headers, LLC2 sequence numbers, SABME/UA/RR and retransmission timers stay with each local Rust adapter.
- The information field is not guaranteed to be one complete PIU; converters must parse and reassemble when required. The embedded APING endpoint requires one complete PIU of at most 1496 bytes.
- This profile is a **data-plane contract**, not a claim that every CP or LU uses LLC2 locally. The constrained MPTN gateway can convert an LU 6.2 session into it. The EE/HPR gateway has its own link, RTP and session adapter and uses the session profile below for verified LU 6.2 routes.
- The owning router rejects unsupported opens. Go's relay checks message validity, route authorization, size, circuit binding and credit without parsing SNA; the concentrator-owned APING endpoint is a separate local consumer.

#### Link fields in a relayed XID3

An XID3 on this profile crosses from the sender's link to the receiver's. Its link fields describe the sender's link (GA27-3136-20, 3.2, XID format 3: "XID sender is using ABM on this link"):

| Byte | Field |
| --- | --- |
| 19 bit 1 | ABM indicator (ABM on LLC2, NRM on SDLC) |
| 21-22 | Maximum BTU the sender can receive |
| 27 | Maximum I-frames received before acknowledgment |

Rules:

1. The adapter that delivers a relayed XID3 to its own station rewrites these fields for its own link: ABM set for that link's mode, bytes 21-22 and 27 clamped to what it honours. An LLC2 adapter sets ABM and clamps to 1496 and 1.
2. The adapter that sends its own station's XID3 onto a circuit clamps bytes 21-22 to what its link can deliver to that station, because no far adapter knows that limit. It leaves the ABM bit and the window to the far adapter. An LLC2 adapter clamps to 1496.
3. Node identity, exchange state, link station role and control vectors cross unchanged.
4. A station with no link of its own (a virtual CP that ends XID3 at the circuit) accepts either mode and answers in the peer's.
5. The concentrator does not rewrite: the wire has no medium field.

NRM and ABM use different XID exchange sequencing (SC30-3422-04, 2.9.11.1.3). Rewriting is sound only because each adapter answers the mode-setting command (SABME or SNRM) on its own link and reports `LinkReady`.

#### Native-only routes

`RouteExport.native_only` marks a route whose node accepts only this profile, such as an SDLC LEN node behind a client that relays its XID3 end to end.

1. The publisher sets it on every route of that node: the CP route and its LU routes.
2. Unset means the route also accepts the session profile. Every route of an earlier publisher is unset, and every route the Rust router publishes is.
3. Go relays the field unchanged in `OriginRouteSnapshot`. A concentrator that predates the field relays it too: Go forwards the published `RouteExport` message, and protobuf keeps fields it does not know.
4. A router that predates the field ignores it and opens the session profile, which the target refuses with `OPEN_FAILURE_UNSUPPORTED`, as before.

### Session profile

`OpenRequest.profile = CIRCUIT_PROFILE_SESSION_V1` selects a carrier-neutral event profile with one LU session per circuit.

- It requires `snusnu.v2`, a live authenticated source LU route, and a live target LU route.
- `SessionEvent` carries complete reduced SNA units (two-byte SNF, three-byte RH, then RU) for BIND, BIND result, information, and UNBIND. An explicit pacing-credit event keeps carrier pacing separate from `CircuitCredit` byte-queue accounting.
- The Go embedded `SNUSNU.PING` service accepts this profile and handles APINGD without a synthetic DLC exchange on the WebSocket. Its private FID2 envelope only adapts the existing Go LU 6.2 responder's internal API; no FID2 address appears in the session event.
- Rust emits HPR/IP session events only after a verified EE/RTP session.

#### Session pacing

Session pacing runs between the session partner and the concentrator end of the circuit; the carrier adapter only translates it. The full contract is the comment on `SessionPacingCredit` in [`proto/snusnu_ws_v1.proto`](../proto/snusnu_ws_v1.proto). In short:

- Units cross with the RH the partner sent, pacing indicator included. The concentrator owes one pacing response for each request that carries it and sends `pacing_credit{normal: 1}` per pacing response. A request without it owes nothing and is accepted: TCP62 carries no session pacing.
- A `pacing_credit` counts pacing responses (`normal`, one per event; `expedited` is zero), never window sizes. Each one the concentrator receives refills its send window, which, like its receive window, comes from the BIND exchange.
- LLC and relayed EE carry pacing end to end (partner IPR or solicited IPM to one credit, one credit to one IPR or solicited IPM). Hop-local EE paces its own hop with the same windows and keeps the peer's indicator toward the circuit. TCP62 clears the indicator of concentrator requests and credits each at once.

[`test-vectors/session_v1_llc_aping.txt`](test-vectors/session_v1_llc_aping.txt) and [`session_v1_llc_snasvcmg.txt`](test-vectors/session_v1_llc_snasvcmg.txt) hold whole LLC sessions to `SNUSNU.PING` as circuit events; the Rust carrier and the Go concentrator tests both replay them.

### Session circuits to the printer service

The concentrator's 5494 printer controller (`SNUSNU.SVC`, with `SNUSNU.PRINTER` accepted for SNASVCMG) accepts `CIRCUIT_PROFILE_SESSION_V1` as well as the native DLC profile. No router carries printer sessions over it yet: the LLC, AnyNet and EE adapters still use the native profile or do not reach the printer, and move over one at a time. This section is the contract they implement.

- **One circuit per LU-LU session.** IBM i's sessions (its SNASVCMG session for `STRMOD`/`ENDMOD` and its QRMTWSC device session) arrive as circuits the router opens from the IBM i LU route to `SNUSNU.SVC` or `SNUSNU.PRINTER`; the first event is `bind_request`. SNASVCMG and CNOS are relayed end to end, not answered by the router.
- **Sessions the controller starts.** The controller opens its own SNASVCMG and QRMTWSC controller sessions. Go sends the router an `IncomingOpen` whose `source_route` is the `SNUSNU.SVC` service route and whose `target` is the IBM i LU route the controller's sessions came from, with `source_receive_allowance_bytes` 65536. After the router accepts, Go's first event is `bind_request`, and the router answers with `bind_result`.
  - Go opens only toward the same router, owner and LU as the sessions IBM i started.
  - The open needs a live route and counts against the owner's service circuits (`SNUSNU_SERVICE_CIRCUITS_PER_OWNER`), like the owner's own opens to the services.
  - A refused open or a reset before the BIND result counts as a refused controller attempt (retried after 5, 10 and 20 s, stopped after 6 in a row).
- **One controller per owner and LU.** All circuits of one owner from one IBM i LU (`NETID.LU` of the source route) share one controller; different owners never share one, even with equal LU names. At most 4 controllers per owner and 64 in all are kept. One without circuits for 10 minutes is dropped, and the next `STRMOD` starts a new one.
- **Units.** Every unit is the SNA unit as the session partner sent it (SNF, RH, RU), RH bits unchanged, *including the pacing indicator*:

  | Unit | Event |
  | --- | --- |
  | BIND request | `bind_request` |
  | BIND response | `bind_result`, `accepted` unless negative |
  | UNBIND request or response | `unbind` |
  | Isolated pacing response (RH `83 01 00`) | `pacing_credit` |
  | Any other unit | `information`, with its flow |

  - Inbound, Go treats `bind_request`, `bind_result` and `unbind` as expedited.
  - Each `pacing_credit` from the router stands for `normal` isolated pacing responses from IBM i (routers send one event per pacing response; see [Session pacing](#session-pacing)).
  - Go sends `pacing_credit{normal: 1}` for each pacing response the controller grants; the router sends IBM i the pacing response its transport needs for the oldest request that carried the pacing indicator.
  - A pacing response IBM i piggybacks on a normal response stays in that response's RH and is not repeated as credit.
  - The controller relies on the pacing indicator of IBM i's requests to grant windows; a router that paces its own hop differently must still deliver IBM i's indicator.
- **Ending a session.** After the `unbind` exchange completes in either direction, Go closes the circuit (`CircuitClose`); a circuit whose UNBIND is not answered within 30 s is closed too.
  - A `CircuitClose` or `CircuitReset` from the router without that exchange ends the session as if its link had failed: a lost device session drops its partial file, a lost controller session is retried.
  - A BIND the controller does not accept (for example a second SNASVCMG session while one is active) and any malformed or out-of-place event reset that circuit only.
  - A controller protocol error resets all of that controller's circuits.
- **Credit.** Go grants 65536 bytes on each session circuit and returns credit as it consumes units.

## Pressure and failure

Each direction has an absolute cumulative `allowance_bytes` for data bytes (`sna_information`, or the reduced units of session events) since circuit creation.

- The opening messages grant the initial allowance; the receiving router raises it with `CircuitCredit` after consuming data from bounded storage. A grant must strictly increase.
- There is no lifetime cap. Instead the window, the allowance minus the bytes already sent in that direction, may never exceed `max_circuit_window_bytes`.
- Go resets the circuit with `RESET_REASON_CREDIT` for data beyond the allowance, or a credit that does not increase or opens too large a window; the connection stays up.
- XID/TEST, link-ready, session pacing credit, `CircuitCredit`, close and reset are uncredited control messages with their own size, rate and queue bounds (below).

### Limits applied by Go

| Limit | Value |
| --- | --- |
| Encoded WebSocket message | 64 KiB (`max_message_bytes`) |
| `sna_information` event and DLC type 1 information field | 1–16 KiB and 0–16 KiB (`max_information_bytes` = 16384) |
| Circuits per connection | 64 (`max_circuits`) |
| Initial allowance and window per direction | 1–1 MiB (`max_circuit_window_bytes` = 1048576) |
| Queued data for one circuit in the recipient's queue | the window (1 MiB) and 1024 events; more means the receiver granted credit it is not reading, and the circuit is reset with `RESET_REASON_QUEUE` |
| Queued uncredited control messages for one circuit | 8 messages and 64 KiB; overflow resets the circuit with `RESET_REASON_QUEUE` |
| DLC type 1 and link-ready events per circuit direction | 32 per second, bursts of 64; faster resets the circuit with `RESET_REASON_QUEUE` |
| Messages a router may send | 256 per second; more closes the connection with 1013 |
| Route snapshots applied | one per second per router; faster snapshots are coalesced |
| Circuits from one owner to one target router | 16 by default (`SNUSNU_ROUTER_CIRCUITS_PER_PEER`); further opens get `OPEN_FAILURE_BUSY` |
| Opens awaiting one target's decision | 32 by default (`SNUSNU_ROUTER_PENDING_OPENS`); pending opens time out after 10 seconds |
| Circuits from one owner to the concentrator's services | 32 by default (`SNUSNU_SERVICE_CIRCUITS_PER_OWNER`) |
| Idle router-to-router circuit | reset with `RESET_REASON_IDLE` after 24 hours without an event or credit in either direction (`SNUSNU_CIRCUIT_IDLE_TIMEOUT`); circuits to the concentrator's services rely on their own timers |

- A router's outbound queue holds every circuit's budget; a router that stops reading until the queue is full is disconnected with 1013.
- Go never drops an oversized message silently: it logs and counts it and does not send it.

### Close codes

Go sends a WebSocket Close frame with one of these codes before it closes a router connection after the upgrade:

| Code | Meaning | Router reconnects |
| --- | --- | --- |
| 4000 | Credential revoked or expired, router deleted, or the owner may no longer use it | after a long delay; needs the owner to act |
| 4001 | Router paused by its owner | after a long delay |
| 4002 | Replaced by a newer connection with the same router credential | after a long delay, since the credential is in use twice |
| 1001 | Connection epoch or snapshot no longer current | promptly |
| 1002 | Protocol violation | promptly, with backoff |
| 1011 | Internal error, for example the database was unavailable | promptly, with backoff |
| 1012 | Concentrator draining or restarting | promptly, with backoff |
| 1013 | Message rate exceeded, or the router stopped reading its queue | promptly, with backoff |

Failures before the upgrade are HTTP errors: 401 for a missing or invalid credential, 403 for an owner without a NETID or a wrong `Origin`, 426 without a supported subprotocol and 503 while draining.

### Ordering and connection loss

- Go preserves event order within each circuit while scheduling many circuits.
- Rust's LLC2 adapter uses local busy/RNR for receive pressure and bounded queues.
- Source and target treat `CircuitClose`/`CircuitReset` as terminal.
- A WebSocket loss or credential revocation withdraws that router's routes and resets all circuits bound to its connection; a reconnect gets a new epoch and starts new circuits.
- Route withdrawal prevents new opens; a lost local endpoint also resets its active circuits.

Go and Rust tests cover welcome and epoch handling, snapshot replacement, route authorization, circuit opens, credit, event ordering, size limits, reset, and reconnect. The V4R4 LLC2 pass-through through two Rust routers and Go is an end-to-end regression path; standalone two-TAP behavior is another.

## Rust router behaviour

How the Rust router applies the protocol:

- **Sizes and credit.** Rust accepts `sna_information` events of 1 to 16384 bytes and never sends more than `RouterWelcome.max_information_bytes` when that field is set. Its initial receive allowance is 16384 bytes, capped by `max_circuit_window_bytes` when set. Each `CircuitCredit` restores the window only for data it has consumed, so its outstanding window never exceeds that allowance. There is no lifetime cap on cumulative allowance. A local LLC2 link still carries at most 1496 bytes per I-field; a larger unit for an LLC2 port fails that route, not the connection.
- **Per-circuit faults.** Data beyond the receive allowance, or a credit that decreases or exceeds the unacknowledged bytes, resets only that circuit with `RESET_REASON_CREDIT`. A per-circuit receive queue overflow resets it with `RESET_REASON_QUEUE`. A repeated credit with an unchanged allowance is ignored. `CircuitClose` ends the whole circuit in both directions. Late messages for recently closed circuits, and messages for unknown circuit IDs, are ignored.
- **Native-only routes.** Rust publishes no route as `native_only`. When an automatic LLC guest dials the managed MAC of a native-only CP, Rust opens one native circuit for the guest's link instead of a SessionV1 circuit per session ([Native-only CPs](automatic-routing.md#native-only-cps)). A native open from a native-only peer to an LLC guest is paired with the guest's link, as any native open is. A native open from a native-only peer to an EE (`[[hpr_ip]]`) guest's LU is accepted. Rust answers the peer's XID3 and carries each of its sessions relayed to the guest ([Native-only CPs](automatic-routing.md#native-only-cps)). An EE guest refuses a native open from any other source with `OPEN_FAILURE_UNSUPPORTED`. EE guests do not yet call a native-only peer, and TCP62 (`[[mptn]]`) guests reach it in neither direction: their sessions still open SessionV1, which the peer refuses. `[[hpr_lan]]` cannot join automatic routing (the configuration refuses it), so it has no concentrator route.
- **Forward compatibility.** Ignored with a rate-limited debug log: envelopes with an empty or unknown body, circuit or session events of unknown kind, Type 1 events Rust cannot deliver, server-to-router messages sent in the wrong direction, and managed CP binding snapshots with an unknown `schema_version`. Multi-part managed CP binding revisions (schema 2) are applied when their `complete` part arrives; schema 1 snapshots are still accepted as one message.
- **Directory limits.** At most 1024 origin routers and 65536 routes from one connection, and at most 4096 undelivered messages for one local port. Snapshots beyond the directory limits are ignored with a warning; a full port queue ends the connection.
- **Liveness and close codes.** Rust sends a Ping every 5 seconds and closes the connection after 15 seconds without any received frame. It logs the code and reason of a server Close frame.
  - Close code 1008 and every code from 4000 to 4999 are treated as an administrative refusal (for example a revoked credential or a paused router); Rust waits 5 to 10 minutes before reconnecting. The concentrator should use the 4000–4999 range only for such administrative decisions.
  - Codes 1001, 1002, 1011, 1012 and 1013, and a close without a code, are transient and retried promptly with jittered exponential backoff.
