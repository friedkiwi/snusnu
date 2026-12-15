# Exported route advertisements

This page describes what the Rust router publishes over its optional WebSocket connection, and how the concentrator validates and relays it.

The router publishes **exported reachability** only: a statement that it currently offers a network-qualified SNA control point or LU/location to remote routers. It does not publish its private route table, TAP names or local converter internals. Local-only routes work with no WebSocket or concentrator. See [OS/400 SNA names](os400-sna-names.md) for the difference between CP, LU, system name and site ID.

- Schema: [`proto/snusnu_routes_v1.proto`](../proto/snusnu_routes_v1.proto). Go and Rust generate bindings from it.
- Its messages ride inside the versioned [WebSocket envelope](websocket-protocol.md). Both `snusnu.v1` and `snusnu.v2` use `RouterWelcome` to establish the connection epoch before route messages.
- Protobuf encoding need not be byte-for-byte canonical: receivers validate decoded fields.

## Snapshot and identity

Snapshots:

- After authentication, the Rust publisher sends a full `RouteSnapshot`, and a new full snapshot whenever its export set changes. Snapshots remove the need for delta ordering in version 1.
- `epoch` echoes the fresh 16-byte value Go assigned in `RouterWelcome`. `revision` starts at 1 and increases for each snapshot in that epoch.
- The receiver applies a valid snapshot atomically, replacing that router's previous set. An empty set withdraws all entries.
- The concentrator accepts only increasing revisions for its current authenticated connection, and discards the whole epoch on disconnect or replacement.

Router identity (see [router identity](router-identity.md)):

- The concentrator creates a stable UUID when a Rust router is onboarded. After WebSocket authentication it sends this server-owned ID and a new server-owned epoch in `RouterWelcome`. Rust logs/displays the assigned ID and has no configuration or outgoing field for setting it.
- The concentrator stamps the **authenticated router ID** in `OriginRouteSnapshot`, filters exports for each recipient's permissions, and relays the result. A publisher cannot name another origin.
- `OriginWithdraw` clears one exact `(router ID, epoch)` when that connection disappears or policy revokes it. A late withdrawal for an old epoch cannot clear a replacement connection.
- Version 1 permits one active WebSocket connection per router ID. Multiple Rust routers at one site have distinct IDs.

Route IDs and references:

- Each export has a nonzero opaque `id`, stable while it denotes the same configured target, and a nonzero `generation` that increments when that ID is retargeted.
- A remote circuit `OPEN` references `(router ID, epoch, id, generation)` through `RouteReference`. The owning router rechecks current readiness and permission when it receives `OPEN`; a published route does not promise capacity.
- The remote routing table is keyed by router ID and route ID. Duplicate matching resources of the same kind, within one router or across routers, need an explicit preference or cause an ambiguous-route error.

What may be published:

- Only **locally originated** exports. A route learned from WebSocket is never re-exported, and the concentrator does not reflect a router's routes back to it. Transitive advertisement would need a separate path-vector design.
- The concentrator publishes its own `SNUSNU.SVC` CP and `SNUSNU.PING` LU 6.2 as a server-owned local route origin. That service appears in the browser and API global directory, with CP MAC `02:53:4E:FF:FF:FF`.

## SNA resource identity and local mappings

- `control_point` holds the SNA network ID and CP name of an APPN node.
- `logical_unit` holds the network ID and LU/location name of one reachable service, its hosting CP, and optional publisher-declared LU types.
- The hosting CP is required. The concentrator ignores an LU export without one and notes it in the router log. The Rust router builds every LU export with its hosting CP and withholds an LU whose hosting CP is not yet known, logging that once per LU.
- An empty type list means unknown. The concentrator ignores type values it does not know. A declaration is directory and compatibility metadata, not a type verified by a successful BIND.
- A CP and an LU can have the same qualified spelling, as in the V4R4 lab, and remain distinct resource kinds. Multiple LUs under one CP can have separate exports.
- The advertisement does not say whether the origin reaches a resource by LLC, AnyNet, Enterprise Extender or another encapsulation.
- LUs an end node registered with `SNUSNU.SVC` arrive from Go in `RegisteredLuSnapshot` and are published as LU 6.2 exports of the attachment that verifies their CP. Go vouches for them; the router adds no LU whose CP it does not verify. See [Registered LUs](websocket-protocol.md#registered-lus).

Local discovery and mapping:

- Each Rust carrier adapter discovers its peer from that carrier's own evidence: LLC XID3 and later management/session traffic, MPTN TCP62 management and BIND, or EE XID3, RouteSetup and BIND. It then submits a versioned owner snapshot to the shared local route registry.
- The registry stores a network-qualified CP or LU, the hosting CP and the attachment to contact. It does not store TCP62 correlators, HPR RTP state or LLC2 sequence numbers.
- The origin maps the selected SNA resource to its local endpoint and converter. Go uses qualified resource names and kind for policy and does not inspect the local encapsulation.
- A native LLC initiator still needs a proxy MAC to start XID. The concentrator distributes its managed CP-to-MAC binding separately from route snapshots.
- The registry accepts a local route only after its carrier has verified ownership. Duplicate identities on different attachments are ambiguous and withheld.
- A removed association withdraws its own proof. A refreshed proof carries a newer generation or revision, so stale circuit references cannot silently retarget.
- Local selection can use all verified NETIDs; the concentrator-assigned NETID filters only the exports published upstream.
- LLC2 PIUs, MPTN session records and HPR NLPs are converted into the shared LU session contract for cross-carrier circuits; their raw bytes are not interchangeable.
- A selected target rechecks readiness when opening a circuit. The [router runtime](router-runtime.md) records which live carrier combinations have passed and which remain under test.

## Validation and limits

- Encoded WebSocket message: at most 64 KiB.
- Route exports per snapshot: at most 256, with unique nonzero route IDs.
- Epoch: 16 bytes. Revisions and generations: nonzero and increasing.
- The concentrator applies at most one snapshot per second per router and coalesces faster ones to the latest.
- SNA NETIDs, CP names and LU names are canonical 1–8 character uppercase SNA names. Hosting CP fields must be complete.
- The server rejects invalid or duplicate exports before replacing the previous set.
- The route-ID history is bounded per connection.
- Frame and circuit limits: see [WebSocket protocol](websocket-protocol.md).

Relay and circuits:

- Live advertisements are connection-scoped and filtered by authorization.
- The concentrator's relay treats SNA PIUs as opaque. Its own APING endpoint is a separate local route that parses SNA through the Go `sna` module.
- Circuit forwarding uses `RouteReference` and checks the referenced router and generation again at the destination. `snusnu.v2` also requires a validated source LU route on `OPEN`.

### LU route withdrawal

An LU route can go while its hosting CP stays, for example after an end node's Delete or the end of its CP-CP sessions. In APPN that removes a directory entry, not a session.

- **Active circuits stay.** A circuit both ends accepted keeps an end whose LU route was withdrawn or retargeted, while the same router connection (same epoch) still publishes that LU's hosting CP route. This holds for both ends, for direct circuits and for sessions `SNUSNU.SVC` splices.
- **New opens are refused.** An open needs the LU route as referenced; a search through `SNUSNU.SVC` no longer finds the LU. An open still pending when the route goes fails with `ROUTE_GONE`.
- **Resets still apply.** Go resets the circuit when the hosting CP route goes, the router reconnects (new epoch), the connection is replaced, or a block, pause or revocation denies the pair. All authorization checks run as before.
- **CP routes.** A circuit to a CP route has no host to fall back on: its withdrawal ends the circuit.
- **Router side.** A router keeps an established circuit to a remote LU whose route went while its hosting CP stays in that origin's snapshot, and follows a new route for the LU for later opens. Its own local LUs leaving the directory gate only new opens and BINDs; an EE RTP path switch for an established session to such an LU is still answered.

Go and Rust tests cover snapshots, identities, stale epochs, route references and circuit opens. The [APING vectors](test-vectors/aping-v4r4.md) document captured application records; the relevant WebSocket and routing tests live alongside each implementation.
