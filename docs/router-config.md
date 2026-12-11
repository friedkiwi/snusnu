# Rust router configuration

`snusnu-router --config FILE` starts multiple independent LLC2 associations and routes. Explicit `[[route]]` entries bind configured peers; with no `[[route]]` entries, the [automatic runtime](automatic-routing.md) selects supported destinations from local observations and the concentrator directory. Each `[[llc]]` entry names the guest MAC on one Linux Ethernet interface; `guest_mac` is always required. For an LLC-to-LLC route, each endpoint uses the opposite peer's `guest_mac` as its local proxy address by default. For an LLC route to a non-LLC target, `[[route]] proxy_mac` can specify the local address the guest contacts; a concentrator route normally obtains it from the server's managed CP binding instead. Several entries may use the same TAP. The process needs permission to open AF_PACKET sockets (for example, `CAP_NET_RAW`).

For the two V4R4 guests used in [the LLC lab](llc-lab.md), save this as `router.toml`:

```toml
[[llc]]
id = "snaa"
interface = "sol5"
guest_mac = "02:00:35:27:23:01"

[[llc]]
id = "snab"
interface = "sol4"
guest_mac = "02:00:35:27:23:02"

[[route]]
from = "snaa"
to = "snab"
bidirectional = true
```

Run `sudo sna_router/target/debug/snusnu-router --config router.toml` from the repository root. Each route selects a target association by its stable local ID. A source must have exactly one target while the current flow-control contract is per association. The loader rejects unknown IDs, ambiguous routes, duplicate associations, invalid MACs and ports without a route before opening any socket. `bidirectional` defaults to `true`.

## Local status page

Add an optional `[web]` table to serve the router's read-only status page:

```toml
[web]
listen = "127.0.0.1:8082"
password = "choose-a-password"
```

Open the configured address in a browser. The page shows locally observed LLC and MPTN peers, connection and circuit state, and routes and managed MACs received from the configured concentrator. It does not enable or deny peers; that policy belongs to whichever concentrator is in use. Omit `password`, or set it to an empty string, to allow access without signing in. Omit `[web]` to leave the page disabled. The HTML, CSS, and JavaScript are embedded in the router binary. The read-only status JSON is at `/api/status` and uses the same password session as the page. The local peer cache is stored beside the router config; for `router.toml` its name is `router.peers.toml`. Entries return as `stale` until the peer is observed again. Received upstream routes are never cached.

The page answers only requests whose HTTP `Host` header names this router: the listen address (any IP address when listening on `0.0.0.0` or `::`), a loopback address, `localhost` or a `*.localhost` name, or a name listed in `allowed_hosts`. Other requests, including those without a `Host` header, get `421 Misdirected Request`; this stops DNS-rebinding pages from reading the status API. Add the name you use in the browser when it is not an IP address:

```toml
[web]
listen = "0.0.0.0:8082"
password = "choose-a-password"
allowed_hosts = ["router.example.lan"]
```

Each request must be read and answered within 10 seconds in total. After 10 failed sign-ins within one minute, from any client, further sign-in attempts get `429 Too Many Requests` until the minute has passed. The router logs a warning at startup when the page listens on a non-loopback address without a password, and when the configuration file is readable by its group or by other users. The file holds the concentrator token and the page password, so give it mode `600`.

`proxy_mac` on `[[route]]` overrides an inferred target address for one LLC-facing direction. A bidirectional LLC-to-LLC route has two different local addresses, so it cannot use one route-level override; use the opposite guests' MACs as shown above.

An optional `[[concentrator]]` entry makes a WebSocket hop another named port. For example, use this as a separate configuration to route one LLC association to `upstream`:

```toml
[[llc]]
id = "snaa"
interface = "sol5"
guest_mac = "02:00:35:27:23:01"
local_cp = "SOLNET.SNAA"
lus = ["SOLNET.SNAA"]
lu_types = { "SOLNET.SNAA" = ["lu_6_2"] }

[[concentrator]]
id = "upstream"
target_cp = "SOLNET.SNAB"
token = "replace-with-router-credential"

[[route]]
from = "snaa"
to = "upstream"
```

`url` is optional. Without it the router connects to `wss://snusnu.crusty.computer/router/v1/ws`. Set `url` to use a different concentrator, for example a local development server:

```toml
[[concentrator]]
id = "upstream"
url = "ws://127.0.0.1:8081/router/v1/ws"
target_cp = "SOLNET.SNAB"
token = "replace-with-router-credential"
```

A `token` is required when `url` is omitted. With an explicit `url`, `token` is optional: omit it or set `token = ""` to send no Authorization header. Plain `ws://` is accepted only for loopback addresses; any other host needs `wss://`. Keep a file containing a real token readable only by the router operator; the token is never printed in logs. The older `--remote-link` command still reads `SNUSNU_ROUTER_TOKEN` from the environment.

### Concentrator connection behaviour

The router connects on a separate thread, so local LLC, MPTN and EE links stay serviced, and a stop signal is honoured, while it connects. TCP connect, TLS, the WebSocket upgrade and the server's welcome must complete within 15 seconds; HTTP redirects are not followed. TCP keepalive is enabled. Once connected, the router sends a WebSocket Ping every 5 seconds and drops the connection when nothing at all has arrived from the concentrator for 15 seconds. A socket write that stays blocked for 10 seconds also drops the connection.

After a failure the router waits before reconnecting. Network loss, timeouts and server restarts use exponential backoff with full jitter: a random delay up to 0.5 s, then up to 1 s, 2 s and so on, capped at 30 s, and reset after a connection has stayed up for 30 s. A rejection waits a random 5 to 10 minutes and is logged at error level: HTTP 400, 401, 403 or 426, a TLS certificate validation failure, a different subprotocol, or a server close with code 1008 or 4000–4999. Configuration errors such as an invalid URL or a remote `ws://` URL stop the router. When the concentrator closes the WebSocket, its close code and reason are logged.

Configured `[[concentrator]]` entries share one WebSocket connection and publish one snapshot of CPs and LUs derived from their attached local peers. An LLC association declares its CP and LUs once on `[[llc]]`; the router uses those declarations for publication and verifies the CP against the guest's XID3 before LLC2 contact. The `target_cp` (and optional `target_lu`) on an LLC concentrator route currently selects one destination from the concentrator's advertised directory. These target fields are temporary per-circuit selection until the router can select a destination from each incoming session. Standalone LLC routes can omit identity declarations. With route `proxy_mac` omitted, the LLC port waits for the server-assigned virtual MAC of the target CP before accepting or transmitting LLC frames. An explicit managed-prefix route `proxy_mac` remains a provisional value and can be replaced by that binding while LLC is disconnected. Configure the OS/400 remote adapter address to the assigned value shown by the concentrator.

For the embedded APING responder, set `target_cp = "SNUSNU.SVC"` and `target_lu = "SNUSNU.PING"` on the concentrator entry, and configure the guest's remote controller for NETID `SNUSNU`, CP `SVC`, and adapter address `02:53:4e:ff:ff:ff`. The guest's local CP and LU must be declared under `[[llc]]` and supported as LU 6.2. This selects the service for that LLC route until destination selection can be derived from each incoming session. The current service supports APINGD only, with a maximum single PIU of 1496 bytes.

An exported LU can optionally declare its supported type on its local peer for the global directory and remote route metadata. In an explicit route, an omitted declaration remains `Unknown`; it is never inferred from the LU name. Keys must also appear in the same peer's `lus`, and duplicate or empty type lists are rejected:

```toml
lus = ["SOLNET.PAYROLL"]
lu_types = { "SOLNET.PAYROLL" = ["lu_6_2"] }
```

Supported values are `lu_0`, `lu_1`, `lu_2`, `lu_3`, `lu_4`, `lu_6_1`, `lu_6_2`, and `lu_7`. IBM defines types 1, 2, 3, 4, 6.1, 6.2, and 7; `lu_0` is the conventional label for a protocol outside those definitions. Existing protobuf numbers are preserved, and the new types are appended. These values are publisher declarations, not proof of a successful BIND negotiation or support for the type's session protocol. [IBM LU type taxonomy](https://www.ibm.com/docs/en/zos/3.1.0?topic=networks-logical-units).

This single-target V5R4 TCP62 gateway accepts initiation from either side.
The `[[mptn]]` definition supplies its local CP/LU export and target identity;
the concentrator entry needs only its URL and optional token:

```toml
[[mptn]]
profile = "gateway"
id = "bob-v5"
local_ip = "10.99.4.11"
peer_ip = "10.99.4.3"
local_cp = "QABOB.SNAB"
peer_cp = "QAALICE.SNAA"
local_node_id = "FFF12345"

[[concentrator]]
id = "upstream"
url = "ws://127.0.0.1:8081/router/v1/ws"
token = "replace-with-bob-router-credential"

[[route]]
from = "bob-v5"
to = "upstream"
converter = "mptn_lu62"
user_tp_hex = "30f0f0f5"
```

For a gateway, omitted `source_lu` and `destination_lu` default to `local_cp`
and `peer_cp` respectively. Set either LU explicitly when it differs from
its CP. The local XID station defaults to the local CP name and the TG number
defaults to 1. `bidirectional = true` and `timeout_seconds = 600` are route
defaults. `user_tp_hex` is the four-byte transaction program used when the
concentrator initiates; it is required for that direction. The current native
user address allocation is specific to the QA fixture, and the gateway serves
one active user session at a time. See [the cross-NETID lab](cross-netid-lab.md).

### Several destinations on one TCP62 listener

An incoming TCP62 Connect names both `source_lu` and its destination LU. The
gateway validates those names against the BIND and selects a `[[route]]` by
the exact network-qualified destination. Different remote locations on one
OS/400 peer may therefore resolve to the same gateway IP and TCP/UDP port 397.
The `destination_lu` on each route selects a target behind that listener; if
there is only one gateway route, it may be omitted and defaults to the
gateway's `destination_lu`. For example, the same Bob listener can select two
concentrator targets:

```toml
[[mptn]]
profile = "gateway"
id = "bob-v5"
local_ip = "10.99.4.11"
peer_ip = "10.99.4.3"
local_cp = "QABOB.SNAB"
peer_cp = "QAALICE.SNAA"
source_lu = "QABOB.SNAB"
destination_lu = "QAALICE.SNAA"
local_station = "BOB"
local_node_id = "FFF12345"
tg_number = 1

[[concentrator]]
id = "alice"
url = "ws://127.0.0.1:8081/router/v1/ws"
token = "replace-with-bob-router-credential"
target_cp = "QAALICE.SNAA"
target_lu = "QAALICE.SNAA"

[[concentrator]]
id = "carol"
url = "ws://127.0.0.1:8081/router/v1/ws"
token = "replace-with-bob-router-credential"
target_cp = "QACAROL.SNAC"
target_lu = "QACAROL.SNAC"

[[route]]
from = "bob-v5"
to = "alice"
converter = "mptn_lu62"
destination_lu = "QAALICE.SNAA"

[[route]]
from = "bob-v5"
to = "carol"
converter = "mptn_lu62"
destination_lu = "QACAROL.SNAC"
```

The gateway publishes `QABOB.SNAB` once and uses separate circuit state for
each destination. The URLs and tokens on these concentrator entries must
match, and destination LUs must be unique on the listener. This multiple
destination configuration remains an opt-in QA gateway configuration. The
`peer_cp` and gateway `destination_lu` describe the original single-target
profile; each additional route supplies its own exact target LU and CP.

### Initiating toward a local MPTN peer

In the reverse direction, a native LLC or concentrator session opens with a
BIND for an LU hosted by the local MPTN peer. For this example that target is
`QABOB.SNAB`, the gateway's `source_lu`. The router resolves the target
LU to `bob-v5`, dials `10.99.4.3:397` from `10.99.4.11`, completes the peer's
MPTN management/CNOS exchange, and sends an outbound Connect whose source is
the initiating LU (for example `QAALICE.SNAA`) and destination is
`QABOB.SNAB`. The Connect correlator and native BIND result belong to that
one session; normal, expedited, abort, and close traffic must use its own
state and credit. The ordinary `--config` runtime supports one standalone
LLC-to-MPTN route or one concentrator-to-MPTN route with a configured LU and TP.

An LLC guest still needs a local adapter address for the target CP. On a
standalone route, that address belongs on `[[route]] proxy_mac`; when the
target is advertised through the concentrator, the concentrator assigns and
publishes the virtual CP MAC. The MPTN peer itself is addressed by IP and
does not need an Ethernet MAC. The standalone reverse example below uses a
route-owned proxy MAC.

When `[[llc]] local_cp` is set, the LLC port checks the guest's format-3 XID CP name against it and blocks LLC2 contact until a matching XID3 arrives. A mismatched or malformed XID3 closes that route; the gate resets after disconnect. The router still publishes configured reachability on WebSocket connection before seeing the guest XID: a passive OS/400 peer may need the concentrator route to receive the XID that elicits its own. Publication therefore asserts configured ownership, while live XID verification gates session activation. LU names remain configuration declarations; XID3 identifies the CP, not individual LUs.

### LLC session carrier (`session_v1`)

`converter = "session_v1"` on the route from an `[[llc]]` peer to the
concentrator replaces the native DLC circuit with one SessionV1 circuit per
LU-LU session. The router then terminates LLC2 itself: it answers the
guest's XID3 as the concentrator CP named by the concentrator entry's
`target_cp` (for `SNUSNU.SVC`, the same 5494 identity the concentrator
presented over the native circuit), demultiplexes the guest's FID2 sessions
by their session addresses, and relays each session, SNASVCMG included,
end to end. Sessions the concentrator starts toward the guest LU (the 5494
controller's own SNASVCMG and QRMTWSC sessions) get session addresses
X'0200' and X'0201' with ODAI=1, as a native 5494 uses. The IBM i
configuration in [Printing from IBM i](printer.md) does not change.

```toml
[[llc]]
id = "printer-v5-llc"
interface = "sol10"
guest_mac = "02:04:ac:05:45:04"
local_cp = "SOLNET.PRTGUEST"
lus = ["SOLNET.S1054504"]

[[concentrator]]
id = "upstream"
url = "ws://127.0.0.1:8085/router/v1/ws"
target_cp = "SNUSNU.SVC"
target_lu = "SNUSNU.SVC"
token = "replace-with-router-credential"

[[route]]
from = "printer-v5-llc"
to = "upstream"
converter = "session_v1"
```

- `local_cp` and `lus` are required. The guest's XID3 must name `local_cp`;
  each LU in `lus` is published as LU 6.2 unless `lu_types` says otherwise.
  A guest BIND names its LU pair; the PLU must be one of `lus` and the SLU a
  concentrator LU. An SLU name without a NETID takes `target_lu` when the
  names match, otherwise the NETID of `target_cp`.
- The LLC address the guest dials is the concentrator's managed virtual MAC
  for `target_cp`, or `proxy_mac` on the route when set.
- The configuration may hold only this one peer, concentrator and route.
- Session pacing stays end to end: units keep the guest's pacing indicator,
  each isolated pacing response from the guest becomes one pacing credit,
  and each credit from the concentrator becomes one pacing response
  (a solicited pacing message with the negotiated window when the BIND
  selected adaptive pacing).
- When a circuit is lost while its session is bound, the router sends the
  guest a cleanup UNBIND (type X'0F'). Losing the LLC link closes every
  circuit; the concentrator treats that as a lost session.
- `debug_delay_mode` and `debug_delay_ms` (at most 10000) hold every new
  session of one mode before it is relayed, to make sessions overtake each
  other in a lab. Leave them out in normal use.

Without the converter the route keeps the native DLC circuit.

### On-demand LLC guests

In automatic mode with a concentrator, an `[[llc]]` guest stays advertised
after its link drops and is dialled when a concentrator session needs it
(see [automatic routing](automatic-routing.md#idle-guests-on-demand-state-and-dialling)).
The optional `[on_demand]` table sets how long and where:

```toml
[on_demand]
expiry_days = 7                                   # 0: withdraw on link drop
state_file = "/var/lib/snusnu-router/guests.json"
```

`expiry_days` counts from the last successful contact with the guest.
Without `state_file` the state is kept beside the router config; for
`router.toml` its name is `router.guests.json`. The directory is created
when missing. When the file cannot be read or written the router logs a
warning and keeps the state in memory only.

## HPR/IP support for Enterprise Extender peers

`[[hpr_ip]]` is the router's HPR over IP attachment. It implements the Enterprise Extender (EE) IP-side link format; EE is the familiar name for this APPN/HPR transport over UDP, while HPR/IP names the protocol used by the attachment. Each entry binds UDP ports 12000–12004 on its `local_ip`, accepts datagrams only from `peer_ip`, and preserves the EE priority port. An HPR/IP link can be attached without any LLC peers. To relay two links, configure two distinct local addresses and route the two IDs together:

```toml
[[hpr_ip]]
id = "ee_a"
local_ip = "192.0.2.1"
peer_ip = "192.0.2.11"

[[hpr_ip]]
id = "ee_b"
local_ip = "192.0.2.2"
peer_ip = "192.0.2.12"

[[route]]
from = "ee_a"
to = "ee_b"
```

Datagrams that are malformed, come from another address, or match no current link or RTP connection state are discarded and counted, with rate-limited warnings; they never end a link or session. A link or session ends only through its protocol's own events, such as LDLC DISC, an RTP connection or path failure, or UNBIND.

HPR/IP↔HPR/IP relays EE datagrams. The loader rejects LLC↔HPR/IP routes and does not translate LLC2 PIUs into AnyNet MPTN or HPR records. Those profiles require explicit protocol converters.

The [V5R4 EE lab](ee-lab.md) records a complete OS/400 pass-through through this HPR/IP configuration on two isolated TAPs.

For a router that terminates an EE link, `peer_lus` is an optional list of
qualified LU names hosted by an answer-only peer. It lets the router advertise
those destinations before that peer initiates a session. Leave it out when the
peer dials out: a validated BIND identifies its LU. The router checks each
configured LU's NETID against the peer CP learned from the live XID3 exchange
before publishing it. XID3 itself identifies the CP but does not list its LUs.

```toml
[[hpr_ip]]
id = "ee_a"
local_ip = "192.0.2.1"
peer_ip = "192.0.2.11"
local_cp = "SNUSNU.SVC"
peer_lus = ["SOLNET.SNAB", "SOLNET.APP1"]
```

For local routing without a concentrator, omit `[[concentrator]]` and use a
router-owned `local_cp`. Add an LLC or MPTN attachment with destination LU
names. The EE peer LU names can be learned from its BINDs; `peer_lus` supplies
answer-only LUs before their first session. Local routes become active only
after the adjacent carrier has supplied its required live identity evidence.

In automatic mode, multiple `[[hpr_ip]]` attachments can share a router with LLC
and MPTN attachments and one concentrator. A two-EE guest session through the
new shared event bridge still needs a live test. An EE-originated LU session can reach an LLC
guest when the LLC attachment declares its own CP (`local_cp`) and reachable
LUs (`lus`). These names are candidate routes until the router verifies that
CP through XID3 and completes native management on the same LLC association.
The local proxy MAC for each LLC attachment is generated from its ID and must
be configured as the EE peer's remote adapter address on the LLC guest when
that guest also dials out. The local web UI shows the generated MAC. An
LLC-originated session can reach a verified EE LU through the same router;
the router checks the incoming CP through XID3 before opening the EE route.
Verified local LLC and MPTN LUs are published to the concentrator only when
their NETID matches its assigned NETID; they remain usable for local routes
when another NETID is assigned. Losing the live peer proof withdraws the
upstream route.

For automatic LLC routing, `local_cp` and `lus` can provide answer-only LU
destinations. These hints enter the upstream directory only after that LLC
attachment's live XID3 identifies the exact configured CP; a different CP
withdraws them. Each hinted LU must share the CP's NETID. The automatic
SessionV1 adapter treats a hinted LU with no `lu_types` declaration as LU 6.2;
an explicit declaration overrides that default, so `lu_4` is not offered as
LU 6.2. LUs learned from generic session observations remain untyped. On an
incoming LU 6.2 session, the
router reserves the entire LLC attachment and repeats XID3 and native
management using the authenticated source CP before forwarding the BIND.

An EE-originated session can also target a local MPTN gateway. TCP62
management confirms the peer LU and NETID, but does not identify a separate
hosting CP. Set the gateway's `peer_cp` as an explicit operator assertion and
`destination_lu` to the exact peer LU. The router advertises that route only
after live management confirms the LU in the asserted CP's NETID. With
`peer_cp` omitted, it leaves the route unavailable. The gateway lends its
UDP/397 socket to the selected user session for expedited data and UNBIND.
MPTN-originated LU 6.2 sessions can use SessionV1 toward an EE peer reached
through the concentrator, or the same router's local EE attachment. The local
path requires a live management observation of the source LU, a configured
`peer_cp` in that LU's NETID, and a verified EE destination LU.

### Sessions to the concentrator (`sessions`)

Each LU session between an EE peer and the concentrator runs on its own
SessionV1 circuit. By default (`sessions = "relayed"`) the session is
carried whole:

- A SNASVCMG BIND to a name the concentrator publishes as an LU is a session
  like any other, even when that name is also the concentrator's CP (the
  printer service LU `SNUSNU.SVC`); CNOS crosses end to end. SNASVCMG to a
  CP that is not published as an LU still gets the router's CP management
  leg.
- A concentrator session toward the EE peer sends its BIND, SNASVCMG
  included, after RouteSetup without a router-generated SNASVCMG/CNOS
  exchange, and keeps the BIND's pacing offer, adaptive included.
- Session pacing runs end to end: units keep the pacing indicator, each
  isolated pacing response from the peer is one pacing credit on the
  circuit and each credit from the concentrator is one IPR, or a solicited
  IPM when the BIND selected adaptive pacing. An unsolicited IPM (window
  reset) is acknowledged by the router.

`sessions = "hop_local"` keeps the earlier behaviour: SNASVCMG to the
concentrator CP is answered by the router, concentrator sessions get a
router-generated SNASVCMG/CNOS exchange first, adaptive offers are declined,
and fixed pacing is terminated on each hop. The concentrator's circuit
still sees the SessionV1 pacing contract: units from the peer keep their
pacing indicator, each IPR from the peer is one pacing credit and each
credit from the concentrator is the IPR for the peer's oldest paced request.

```toml
[[hpr_ip]]
id = "ee_a"
local_ip = "192.0.2.1"
peer_ip = "192.0.2.11"
sessions = "hop_local"
```

Sessions between an EE peer and a local LLC or MPTN attachment keep
hop-local pacing either way.

Several concentrator-started sessions can run toward an EE peer at once,
such as the 5494 controller's SNASVCMG and `QRMTWSC` sessions. As in native
HPR, sessions with the same class of service over the same route share one
RTP connection: the first BIND sets it up, later BINDs are sent on it
without a new RouteSetup, and a session with a different class of service
or route gets its own connection. Each session ends on its own, by UNBIND
or a reset of its circuit, and the router releases the RTP connection when
its last session ends. Sessions the EE peer starts run on the peer's own
RTP connections. With `sessions = "hop_local"`, only one concentrator-started
session at a time is accepted, because each one opens its own SNASVCMG
exchange first. Up to 32 concentrator-started sessions can be open per EE
link; further opens are refused as busy.

## Experimental HPR LAN to HPR/IP media route

`[[hpr_lan]]` describes one HPR-capable OS/400 Ethernet peer through AF_PACKET. Its `proxy_mac` is the remote adapter address configured on that guest. Pair it with one `[[hpr_ip]]` port on an IP address assigned to the host. The media adapter code translates HPR LAN UI framing and EE UDP framing while preserving HPR NLP bytes. **The runtime currently rejects this configuration as unsupported** until it can validate XID3 transmission-group agreement across both media before SETMODE. The example records the intended configuration shape for that integration test.

```toml
[[hpr_lan]]
id = "lan_a"
interface = "sol6"
guest_mac = "02:04:ac:05:45:04"
proxy_mac = "02:04:ac:05:45:05"
experimental = true

[[hpr_ip]]
id = "ee_b"
local_ip = "192.0.2.2"
peer_ip = "192.0.2.12"

[[route]]
from = "lan_a"
to = "ee_b"
```

The loader requires `experimental = true` and rejects HPR LAN routes to LLC, AnyNet, WebSocket or another HPR LAN port. It still returns an explicit unsupported error for the HPR LAN to HPR/IP pair. The HPR LAN adapter negotiates its HPR SAP from XID3; no fixed `0xC8` SAP is configured. The [direct V5R4 HPR LAN baseline](hpr-lan-lab.md) documents the guest configuration used to validate the adapter.

### Spoofing and peer authentication for EE and AnyNet

Enterprise Extender and AnyNet have no peer authentication of their own. The router accepts their traffic only from the configured `peer_ip`, but a source IP address can be forged on a shared network. The router validates every datagram and acts only on those that match state the protocol itself defines, such as an outstanding node-pair keepalive or an existing RTP connection and its sequence numbers, so forged junk is discarded instead of tearing sessions down. It cannot tell a well-formed forged packet from a real one. Protect these links at the network layer: use IPsec between the router and the IBM i, carry the traffic over a VPN, or filter ingress so that only the real peer can send from its address to the router's EE and AnyNet ports. The router itself adds no authentication or encryption to these protocols.

## MPTN support for IBM AnyNet peers

IBM calls its implementation of Multiprotocol Transport Networking (MPTN) **AnyNet**; the Rust config uses the protocol name. A `relay` profile forwards MPTN records between two IP peers, while a `gateway` profile converts one MPTN LU6.2 session to a native SNA circuit. These profiles need different session handling, so the `profile` field is required. [IBM's glossary](https://www.ibm.com/docs/en/i/7.4.0?topic=glossary-) describes the AnyNet and MPTN relationship.

Two `[[mptn]]` relay ports can form a standalone IP-to-IP route for AnyNet peers. Each port binds TCP and UDP port 397 on its `local_ip` and accepts only the configured `peer_ip`. The adapter handles **one TCP62 LU6.2 session at a time** and validates complete MPTN records before forwarding them. It also validates and rewrites IPv4 UDP/397 node-pair keepalives (`0x84`), including response correlation: a response is forwarded only while a request to that peer is outstanding. UDP/397 expedited traffic (`0x83`), unknown or malformed datagrams, unmatched keepalive responses and datagrams from other addresses are discarded with a rate-limited warning; they never close the session. The session ends when either TCP connection closes, through the TCP62 peers' own keepalive timeout, or through UNBIND. This is a constrained MPTN relay.

```toml
[[mptn]]
profile = "relay"
id = "mptn_a"
local_ip = "192.0.2.1"
peer_ip = "192.0.2.11"
local_lu = "SOLNET.SNAA"
remote_lu = "SOLNET.SNAB"

[[mptn]]
profile = "relay"
id = "mptn_b"
local_ip = "192.0.2.2"
peer_ip = "192.0.2.12"
local_lu = "SOLNET.SNAB"
remote_lu = "SOLNET.SNAA"

[[route]]
from = "mptn_a"
to = "mptn_b"
```

Each `local_ip` must already be assigned on the host. Binding TCP and UDP port 397 requires root or `CAP_NET_BIND_SERVICE`. `local_lu` identifies the LU reached through this port's `peer_ip`; `remote_lu` is the LU at the other end of the route. Set both names or omit both, and use the reciprocal pair on the opposite port. With names present, the adapter validates MPTN Connect LU identities and correlator before forwarding the session. The loader rejects duplicate MPTN listener IPs and routes between a relay profile and LLC, HPR/IP or WebSocket profiles until a session converter is implemented. IBM AnyNet addressing may embed provider IP addresses, so successful use still depends on paired peer configuration and trace validation.

The [V5R4 AnyNet lab](anynet-lab.md) records an OS/400 pass-through over the configured TCP relay.

## Standalone LLC to MPTN gateway

An ordinary `--config` route can convert a native LLC2 LU6.2 session into
TCP62 for one local MPTN peer. This staged lab example uses V4R4 on
`sol5` as the initiator and V5R4 at `10.99.4.3` as the MPTN destination:

```toml
[[llc]]
id = "v4-alice"
interface = "sol5"
guest_mac = "02:00:35:27:23:01"
local_cp = "SOLNET.SNAA"
lus = ["SOLNET.SNAA"]

[[mptn]]
profile = "gateway"
id = "v5-bob"
local_ip = "10.99.4.10"
peer_ip = "10.99.4.3"
local_cp = "SOLNET.SNAB"
peer_cp = "SOLNET.SNAA"
source_lu = "SOLNET.SNAB"
destination_lu = "SOLNET.SNAA"
local_station = "SNAB"
local_node_id = "fff12345"
tg_number = 1

[[route]]
from = "v4-alice"
to = "v5-bob"
converter = "mptn_lu62"
proxy_mac = "02:00:35:27:23:02"
user_tp_hex = "30f0f0f5"
timeout_seconds = 600
```

The proxy MAC is the address configured on the initiating LLC guest for the
MPTN-hosted CP. `user_tp_hex` is the four-byte LU6.2 transaction program
name in hexadecimal. `timeout_seconds` bounds session setup; an established
session remains open until a peer closes it or the router stops. The loader requires exactly one LLC peer, one gateway,
one bidirectional route, one exported LLC LU, and matching CP/LU NETIDs.
The converter runs one isolated circuit at a time and rearms after it closes.
It handles TCP62 normal records and correlated UDP X'83' expedited delivery
and normal-end abort; unsupported termination RUs fail closed. The [AnyNet lab](anynet-lab.md)
records a V4R4-to-V5R4 Sign On through this ordinary config path.

### Concentrator to a local MPTN peer

The concentrator can also supply the native circuit. The local router
publishes its MPTN-hosted LU once; an authenticated incoming circuit from the
configured source CP opens an outbound TCP62 session to the peer. For example:

```toml
[[mptn]]
profile = "gateway"
id = "bob-v5"
local_ip = "10.99.4.11"
peer_ip = "10.99.4.3"
local_cp = "QABOB.SNAB"
peer_cp = "QAALICE.SNAA"
source_lu = "QABOB.SNAB"
destination_lu = "QAALICE.SNAA"
local_station = "BOB"
local_node_id = "FFF12345"
tg_number = 1

[[concentrator]]
id = "alice"
url = "ws://127.0.0.1:8081/router/v1/ws"
token = "replace-with-bob-router-credential"
target_cp = "QAALICE.SNAA"
target_lu = "QAALICE.SNAA"

[[route]]
from = "alice"
to = "bob-v5"
converter = "mptn_lu62"
destination_lu = "QAALICE.SNAA"
user_tp_hex = "30f0f0f5"
timeout_seconds = 300
```

This is one isolated reverse circuit at a time. The [cross-NETID lab](cross-netid-lab.md)
records Alice V4R4 reaching Bob V5R4 Sign On through this route. Normal
return-home teardown is still being validated.

### Per-session MPTN relay (`mptn_lu62_relay`)

The `mptn_lu62` converters above end SNASVCMG locally and rewrite user
BINDs to the V4R4 or default-mode profiles they were validated against.
An IBM i V5R4 AnyNet APPC controller that drives a 5494 printer needs more:
its SNASVCMG, `QRMTWSC` controller and device sessions must reach the
concentrator concurrently, as they do over native LLC. The
`mptn_lu62_relay` converter carries every TCP62 association of one guest on
**one** native WebSocket circuit (NativeDlc profile):

- The router stands in for the guest on the circuit. It sends the guest's
  CP name (`local_cp`) in an XID3 with a fixed **primary** role; the
  concentrator answers as secondary. `local_node_id` is presented as-is, so
  it may be the guest's IBM-assigned node ID.
- Each TCP62 association gets its own FID2 address. Guest-started sessions
  use ODAI=0, OAF X'02' and the lowest free DAF from X'01'; sessions the
  concentrator starts keep the addresses in its BIND and get an outbound
  TCP62 association from `local_ip` to `peer_ip:397`. Sessions are keyed by
  (ODAI, DAF, OAF), so a controller and a device session at the same DAF/OAF
  with different ODAI are distinct.
- BINDs, SNASVCMG included, are relayed end to end. Only the native maximum
  RU size is clamped to X'C7' when the TCP62 image offers more. Positive and
  negative BIND responses become MPTN_Connect responses and back.
- Pacing is hop-local: the router paces its native sends with the windows
  negotiated in the BIND response, consumes the concentrator's IPRs and sends
  IPRs for inbound PI once the record is queued to TCP. IPRs never cross to
  TCP62.
- TCP62 and UDP X'83' expedited data (for example SIGNAL `C9000100 01`)
  become native EFI PIUs; the TCP62 X'03' acknowledgement is sent only after
  the circuit reports native delivery. Native EFI responses return as TCP62
  expedited records.
- A native UNBIND becomes a TCP62 Abort carrying the UNBIND image, and a
  TCP62 Abort becomes a native UNBIND. A TCP62 association that closes
  without Abort gets a cleanup UNBIND. Losing the circuit aborts every
  association; the router then reconnects with fresh state.

The route needs no `user_tp_hex` (it is rejected), and the loader requires
exactly one gateway, one concentrator and one bidirectional gateway →
concentrator route. The concentrator `target_cp`/`target_lu` must equal the
gateway's `peer_cp`/`destination_lu`. The printer lab target is
[`sna_router/examples/prtguest-anynet-relay.toml`](../sna_router/examples/prtguest-anynet-relay.toml):

```toml
[[mptn]]
profile = "gateway"
id = "prtguest-anynet"
local_ip = "10.99.4.11"
peer_ip = "10.99.4.2"
local_cp = "SOLNET.PRTGUEST"
peer_cp = "SNUSNU.SVC"
source_lu = "SOLNET.S1054504"
destination_lu = "SNUSNU.SVC"
local_station = "PRTGUEST"
local_node_id = "05D00001"
tg_number = 1

[[concentrator]]
id = "upstream"
url = "ws://127.0.0.1:8085/router/v1/ws"
token = "qa-alice-router-token-1234567890"
target_cp = "SNUSNU.SVC"
target_lu = "SNUSNU.SVC"

[[route]]
from = "prtguest-anynet"
to = "upstream"
converter = "mptn_lu62_relay"
```

The guest's real address is `10.99.4.2`; add the router address on the
guest TAP first (`ip addr add 10.99.4.11/32 dev sol10`) and run with root or
`CAP_NET_BIND_SERVICE` for TCP/UDP 397. The guest's AnyNet controller must
resolve `SNUSNU.SVC` to `10.99.4.11`. The guest's TCP62 images of the 5494
BINDs have not been captured yet; the relay's unit tests use the native
images from the working LLC trace with the V5R4 TCP62 Connect profile.

### AnyNet session carrier (`session_v1`)

`converter = "session_v1"` on the gateway → concentrator route replaces the
native circuit of `mptn_lu62_relay` with one SessionV1 circuit per TCP62
association. The router then terminates only TCP62:

- A guest MPTN_Connect opens a circuit from `source_lu` to the concentrator
  `target_lu`; the BIND image in the Connect is the circuit's first unit and
  the concentrator's BIND response becomes the Connect response.
  SNASVCMG is relayed like any other session.
- A concentrator session toward `source_lu` becomes an outbound TCP62
  association from `local_ip` to `peer_ip:397`, its Connect carrying the
  concentrator's BIND.
- TCP62 and UDP X'83' expedited data cross as expedited units; the X'03'
  acknowledgement follows once the unit is queued to the circuit.
- A TCP62 Abort carrying an UNBIND, by TCP or UDP X'83', is relayed; the
  concentrator's UNBIND response closes the association. A concentrator
  UNBIND becomes a TCP62 Abort and the router answers it toward the
  concentrator. An association that ends without UNBIND loses its circuit,
  and a circuit lost while bound sends the guest an empty Abort.
- TCP62 has no session pacing: a concentrator unit carrying the pacing
  indicator loses it on TCP62 and is credited back to the circuit at once.
  Guest units cross as sent, normally without the indicator, so the
  concentrator owes them no pacing response.

The configuration is the relay's above with `converter = "session_v1"`.
`peer_cp`, `local_station`, `local_node_id` and `tg_number` are not used;
`destination_lu`, when set, must equal the concentrator `target_lu`. The
route takes no `proxy_mac`, `destination_lu`, `user_tp_hex`, `user_mode`,
`timeout_seconds` or debug delay.
