# Automatic routing contract

This page describes how the router finds routes when its configuration has no `[[route]]` entries. Explicit `[[route]]` configurations keep their separate fixed-route behavior.

## How routes are found

- Each configured LLC, MPTN `gateway`, and HPR/IP attachment is a source and a possible destination.
- Each carrier discovers its adjacent peer with its own protocol, then updates the shared local route registry.
- The router selects one unambiguous live CP or LU next hop for each new session. Missing or ambiguous destinations fail closed and are logged; frames are never broadcast to all attachments.

What each carrier needs as proof:

- **LLC.** The adjacent OS/400 peer must dial out to a proxy MAC. The router answers XID, verifies the peer CP from XID3, and publishes the verified CP name as an LU 6.2 location (on an APPN link OS/400 always accepts sessions for LCLCPNAME), and learns other LUs from management and session evidence. A unique verified CP can start a local session before the target LU is known, but the exact LU is registered only after a positive BIND. A passive LLC peer that never dials out stays undiscovered.
- **MPTN.** Validates TCP62 management/BIND and tracks a lease on the adjacent peer.
- **EE.** Validates XID3, HPR control and RouteSetup/BIND; an XID CP alone does not prove every LU.
- **Configured names.** Optional CP/LU names are candidate hints and become reachable only with the required live proof. Exception: an LLC guest's configured `local_cp` and `lus` are advertised on demand when a concentrator is configured (see [Idle guests](#idle-guests-on-demand-state-and-dialling)).

## Registry and adapters

- The registry owns reachability, not carrier sockets or correlators.
- A route selection carries an attachment and a versioned lease; withdrawal or peer replacement invalidates old selections.
- An adapter owns link timers, acknowledgments, flow control and discovery lifetime.
- The shared session bridge carries BIND, result, information, pacing credit, UNBIND and reset; converter code on each carrier maps those events to its wire format.

## With and without a concentrator

- Local routes work without a concentrator, including identities outside any one owner's upstream NETID.
- With a concentrator, its Welcome assigns the router one NETID. Only locally verified CP/LU identities in that NETID are published upstream. Received routes are never republished.
- Managed proxy MAC bindings and peer authorization come from the concentrator; they are separate from local discovery.

## Supported paths

- Local LLC↔LLC, LLC↔MPTN and MPTN↔MPTN session paths, EE↔LLC/MPTN, and multiple EE attachments.
- One process-long LLC/TCP62 owner is shared with the EE runtime.
- A selected local MPTN session may lease a verified LLC dialout adjacency; the adjacency returns to discovery after the session.
- Distinct EE attachments use bounded `SessionEvent` bridges, and a failed EE attachment is retired independently.
- The HPR LAN prototype and the MPTN `relay` profile remain separate explicit configurations.

## LLC guests and concentrator CPs

An LLC guest that dials the managed MAC of a concentrator CP gets one LLC2 association that carries all of its LU-LU sessions, like the [LLC session carrier](router-config.md#llc-session-carrier-session_v1).

- Each session, SNASVCMG and CNOS included and in any mode, is relayed end to end on its own SessionV1 circuit. The router answers none of them itself.
- A session the guest starts must name, as its partner LU, an LU 6.2 LU that the concentrator advertises under the CP the guest dialled, for example `SNUSNU.PING` under `SNUSNU.SVC`. Its own LU must be in the guest CP's NETID and is published when the session opens.
- The exception is `SNUSNU.SVC`, which is the guests' APPN network node server (see below). On its association, a session for an LU that `SNUSNU.SVC` does not host goes on the `SNUSNU.SVC` LU's circuit, and the concentrator routes it on.

### SNUSNU.SVC as network node server

An end node with `NETSERVER((SNUSNU SVC))` takes `SNUSNU.SVC` as its network node server over its link to `SNUSNU.SVC`. The router presents that association's XID3 as a network node with CP services and CP-CP sessions (byte 9 bits X'70'). The concentrator does the rest:

1. CP-CP sessions in mode `CPSVCMG`, one bound by each side, and CP capabilities both ways. `SNUSNU.SVC` asks for no topology or management services.
2. Register and Delete for the end node's LUs, acknowledged. The registered LUs join the directory as LUs of the end node's CP (see [Registered LUs](websocket-protocol.md#registered-lus)):
   - only on a CP-CP session whose BIND names the CP the router verified, and only for LUs in that CP's NETID;
   - the end node's router publishes them while it verifies that CP; other routers see them as ordinary LU routes;
   - a Delete, or the end of the CP-CP session, withdraws them.
3. Locate searches, answered from the directory that the end node's owner may reach:
   - a concentrator LU is found at `SNUSNU.SVC`, one hop;
   - an LU 6.2 route of another router, registered LUs included, is found at its hosting CP, two hops. The route's second TG is numbered 1, the TG the router's XID3 offers that end node;
   - an LU registered by an end node on a native circuit to `SNUSNU.SVC` is found at that end node's CP, and its BIND goes on that circuit;
   - anything else is not found (sense X'08400007').
4. The end node then binds the session to `SNUSNU.SVC` with that route (RSCV X'2B'). The concentrator advances the current hop count and relays the BIND on a circuit to the destination LU as the origin's owner. It then relays every unit unchanged in both directions, pacing and UNBIND included. An unknown LU gets -RSP(BIND) X'0806'; an unreachable one gets X'0801'.

Without a server in `NETSERVER`, OS/400 brings the link up but starts no CP-CP sessions and reports nothing.
- A session the concentrator starts toward a guest LU joins the guest's live association with the session's source CP. Without one, the router dials the guest (see below).
- While a guest is linked to a concentrator CP, a local MPTN session cannot borrow that association.
- A session that an EE peer on the same router starts toward a guest LU joins the guest's live association with the EE peer's CP, else with `SNUSNU.SVC`. Without either, the router dials the guest from `SNUSNU.SVC`'s managed MAC. The session runs end to end like a concentrator session: the guest answers SNASVCMG and CNOS itself, for whatever LU the EE peer binds from. The router counts itself as one hop on the BIND's route.
- A session that a guest starts toward an EE peer LU goes through `SNUSNU.SVC` and back to the EE peer, also end to end.
- A session that an EE peer starts toward an LU on another router goes on the `SNUSNU.SVC` LU's circuit, like an LLC guest's session on its association with `SNUSNU.SVC`. The concentrator advances the BIND's route and opens the circuit to the destination from `SNUSNU.SVC`, so an LLC guest there receives it on its association with `SNUSNU.SVC`. Sent straight to the destination's router, the guest would see it from the EE peer's CP with the route one hop short, and refuse it (UNBIND X'8004').

### Direct link to a guest on another router

An LLC guest can also dial the managed MAC of a CP on another router. The router presents that CP as an adjacent end node.

- The link carries sessions with the LUs that CP hosts, each on its own circuit. A BIND for any other LU gets -RSP(BIND) X'0806'.
- Sessions that the other guest starts still arrive through `SNUSNU.SVC`.
- An end node uses the link only for a remote location listed under that CP. Otherwise it asks its network node server, and the session goes through `SNUSNU.SVC`.

On the end node:

1. Create the controller, with `ADPTADR` set to the CP's managed MAC from the directory:

   ```
   CRTCTLAPPC CTLD(name) LINKTYPE(*LAN) SWTLINLST(line) RMTNETID(netid) RMTCPNAME(cp) ADPTADR(mac)
   ```

2. List each remote location under that CP:

   ```
   ADDCFGLE TYPE(*APPNRMT) APPNRMTE((location netid *NETATR cp netid *NONE *NO *NO *NO *NO *BLANK))
   ```

3. Vary the controller on:

   ```
   VRYCFG CFGOBJ(name) CFGTYPE(*CTL) STATUS(*ON)
   ```

### Idle guests: on-demand state and dialling

IBM i drops an idle switched LAN link about 30 seconds after its last session ends. The router keeps such a guest advertised in an on-demand state.

- **What stays published.** The CP its XID3 proved and the LUs its BINDs proved, after the link drops. A guest configured with `local_cp` (and `lus`) on `[[llc]]` is advertised the same way from startup.
- **State file.** The remembered identity is written to a small state file and restored after a router restart. It expires `expiry_days` (default 7) after the last successful contact, a link that came up or a guest BIND; see [`[on_demand]`](router-config.md#on-demand-llc-guests).
- **Learned LUs.** Each LU learned from a BIND, or found by `SNUSNU.SVC` behind the guest's CP, is withdrawn on its own after `[learned_lus] expiry_days` (default 7) without a BIND or sighting; see [Learned LUs](router-config.md#learned-lus).
- **Identity change.** A verified XID3 from the guest with another CP replaces the remembered identity and withdraws a configured `local_cp` that differs.

A session the concentrator starts toward an idle guest makes the router dial it as the calling station:

1. **Dial.** TEST, then a null XID and its XID3, from the managed virtual MAC of the session's source CP, presenting that CP as fixed primary, so the guest sees the source CP as its adjacent CP. One guest can therefore have several associations at once, one per partner MAC.
2. **Check identity.** The guest's XID3 must show the CP the router remembers; otherwise the link is dropped.
3. **Settle roles.** A negotiable (or fixed secondary) guest becomes secondary and the router sends SABME, as IBM i expects of a caller. A guest that declares fixed primary keeps that role; the router turns secondary and waits for the guest's SABME.
4. **Start sessions.** Sessions that arrive while the router dials are accepted and wait on their own circuits; each gets its own session addresses once the link is up.

When the dial fails (no answer, a refused or different XID3, or no link within 30 seconds), the waiting circuits are closed before their BIND is answered, as for any circuit lost while its BIND is pending.

### Liveness

- **Silent links.** After 30 seconds without a frame from the guest, the router polls a connected link (an LLC RR command with the poll bit). Three unanswered polls, 4 seconds apart, drop the link as if the guest had disconnected. IBM i polls an idle link every 10 seconds by default, so a healthy guest never reaches this.
- **Probes.** The concentrator asks the router about each guest every few minutes (`NodeProbe`, see [the protocol](websocket-protocol.md#node-probes)). A connected link answers at once. An idle guest gets an LLC TEST command from its attachment's own proxy MAC; the answer, or its absence after 6 seconds, is reported. The directory shows the result as the guest's status.

### IBM i settings for an idle guest

An end node with `SNUSNU.SVC` as network node server needs nothing: its CP-CP sessions keep the link up, and the router dials it when the router starts.

Without a network node server, to stay reachable while idle, an IBM i guest needs one of:

- **Keep the link up.** The router then never has to dial. On the APPC controller whose `ADPTADR` is the concentrator CP's managed MAC:

  ```
  CHGCTLAPPC CTLD(name) SWTDSC(*NO)
  ```

- **Accept incoming calls.** Either:
  - a varied-on APPC controller per partner CP, `LINKTYPE(*LAN)` with `ADPTADR` set to that CP's managed MAC and `INLCNN(*DIAL)` (the default, which also answers) or `INLCNN(*ANS)`; or
  - `AUTOCRTCTL(*YES)` on the Ethernet line description, so the system creates an APPC controller for a new caller (from a model controller with `MDLCTL(*YES)` when one exists).

  The guest must answer XID3 with the CP it showed before.

### Native-only CPs

A CP whose routes are all [native-only](websocket-protocol.md#native-only-routes) (for example an S/36 behind an SDLC client) takes no SessionV1 circuit. An LLC guest that dials its managed MAC gets its whole link on one native circuit instead:

1. The router verifies the guest's XID3 CP and publishes it, as above.
2. It opens one native circuit from the guest's CP route to the native-only CP route and relays the guest's XID3 on it.
3. The peer's XID3 comes back with its link fields rewritten for LLC2 (see [Link fields in a relayed XID3](websocket-protocol.md#link-fields-in-a-relayed-xid3)).
4. SNASVCMG, CNOS and every BIND then cross end to end on that circuit. The router answers none of them.

A CP with any route that is not native-only keeps one SessionV1 circuit per session.

A native-only peer can also open a native circuit to an EE guest's LU. The router stands in for the link:

1. It answers the peer's XID3 itself, as the EE guest's CP with node ID X'FFF12345'.
2. It splits the circuit by session. Each BIND, SNASVCMG included, starts one relayed session to the guest over EE.
3. A back-level BIND (no control vectors, unqualified names) is sent to the guest in the extended form, with qualified names and an X'60' FQPCID. The guest's responses go back in the peer's form.
4. Pacing crosses end to end.

The router accepts this only from a source route that is native-only. TCP62 guests and an EE guest calling a native-only peer are not supported yet.

## AnyNet guests

An AnyNet guest is handled the same way on its MPTN `gateway` listener. Each TCP62 association already carries one LU-LU session.

- When its Connect names an LU the concentrator advertises, the session is relayed end to end on its own SessionV1 circuit, SNASVCMG and CNOS included.
- Its source LU must be in the NETID of the CP named in the BIND's FQPCID and in the router's assigned NETID, and must not already be learned behind another gateway. Its target must be an LU 6.2 LU that takes SessionV1.
- Once such a session is bound, its source LU is published as reachable through that gateway.
- A session the concentrator starts toward a published guest LU becomes a new outbound TCP62 association, so concurrent sessions run in both directions.
- Connects to any other LU keep the local path.

## Verification status

- **2026-12-12, network node server.** V4R4 end node `SOLNET.S1044444` (LLC, automatic router) took `SNUSNU.SVC` as its server right after `CHGNETA`: CP-CP sessions, CP capabilities and Register. `DSPMODSTS DEV(SVC) MODE(CPSVCMG)` showed both sessions. `STRPASTHR RMTLOCNAME(S1054504)` with no remote location entry made a Locate. It was found at `SOLNET.PRTGUEST`. The BIND carried RSCV `02 01` (TG 1 to `SNUSNU.SVC`, TG 1 to `SOLNET.PRTGUEST`). V5R4 accepted it with current hop 2, and V4R4 reached the V5R4 Sign On and main menu.

- **2026-11-03, local MPTN↔LLC, both directions.** V5R4 TCP62 → standalone Rust → V4R4 LLC2 reached remote Sign On at 19:07:34 UTC; the LLC target was selected by its unique verified CP, then the exact LU was learned from a positive user BIND. V4R4 LLC2 → standalone Rust → V5R4 TCP62 reached remote Sign On at 19:11 UTC.
- **Through the QA concentrator.** V5R4 TCP62 → Rust → QA concentrator → Rust → V4R4 LLC2 reached remote Sign On. Both directions of V5R4 EE↔V4R4 LLC2 also reached remote Sign On. V5R4 EE reached the embedded APING responder.
- **Local EE↔LLC, no concentrator.** V4R4 LLC2 → standalone Rust → V5R4 EE reached remote Sign On at 19:16:06 UTC. V5R4 EE → standalone Rust → V4R4 LLC2 reached remote Sign On at 19:32:13 UTC, using the verified LLC dialout adjacency borrowed by the EE session.
- **EE↔EE across routers: QA concentrator and scripted end nodes only.** Two routers, each presenting `SNUSNU.SVC` to a scripted V5R4-shaped end node, run against the QA concentrator: CP-CP sessions and Locate through `SNUSNU.SVC`, a RouteSetup past `SNUSNU.SVC`, BINDs both ways (current hop 2 at the destination), a refused subsequent BIND, data, adaptive pacing and UNBIND from either end. No live session between two EE guests has passed yet. To run it:
  1. `(cd concentrator && go build -o /tmp/qa ./cmd/snusnu-concentrator-qa)`
  2. `cd sna_router && SNUSNU_QA_CONCENTRATOR=/tmp/qa cargo test -p snusnu-router ee_cross_router -- --ignored`
- **Multiple EE attachments: code-gated only.** The in-process EE↔EE bridge test exchanges BIND/result, information in both directions, credit and UNBIND, then withdraws one destination while another pair stays open. No live session between two EE guests through that bridge has passed yet.
- **MPTN↔MPTN and MPTN→EE: in-process only.** Tests cover deferred target open, BIND/result, bidirectional information, credit, UNBIND and close/lease cleanup; these are not two-peer live guest results. A cold destination LU is withheld when another verified local CP in the NETID makes the fallback ambiguous; the router must not guess the LLC peer.
- **EE→MPTN egress: in-process only.** Passed with a synthetic TCP62/UDP peer: BIND/result, normal data in both directions, credit, UNBIND and UDP socket release. Live OS/400 MPTN↔EE interworking is unverified.
- **Same-link reuse, master `ef8c033`.** A controlled V5R4 EE source `ENDJOB` closed one QA circuit. The router returned the same verified V4R4 LLC carrier and accepted a reverse call about 10 ms later without new XID or SNASVCMG; the reverse call reached V5R4 remote Sign On. Alice's controlled `ENDJOB` then closed the reverse QA circuit at 19:54:12 UTC; native user UNBIND completed and the verified LLC adjacency stayed available. The guest's idle LLC DISC about 32 seconds after the first return can limit later reuse.

See [router runtime](router-runtime.md), [HPR/IP gateway](hpr-gateway.md), [route advertisements](route-advertisements.md), and the [cross-NETID lab](cross-netid-lab.md).
