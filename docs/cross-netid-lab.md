# Isolated cross-NETID router lab

This page records the cross-NETID lab. The main route is V5R4 AnyNet to router A, WebSocket through the QA concentrator, then router B to V4R4 LLC2, with V5R4 starting a pass-through to V4R4. Later sections test the reverse direction and standalone routers.

## Topology

| Role | Test system | TAP | TN5250 ports | Local CP/LU | QA owner |
| --- | --- | --- | --- | --- | --- |
| V4R4 destination | `/tmp/snusnu-cross-netid/v4-alice` | `sol8` | 25183, 25184 | `QAALICE.SNAA` | Alice |
| V5R4 initiator | `/tmp/snusnu-cross-netid/v5-bob` | `sol9` | 9571, 9572 | `QABOB.SNAB` | Bob |

- The two OS/400 guests and routers must use different owners and NETIDs.
- This topology is separate from the `SOLNET` regression guests in the [LLC lab](llc-lab.md) and [AnyNet lab](anynet-lab.md).
- The directories are offline copies of powered-off test systems, made on 2026-11-02. They are not copies of the original private templates.
- The copies use their own TAPs and console ports. The source guests keep `sol5`/`sol7` and their original ports.
- The host filesystem does not support reflink copies, so the two copies take about 9 GiB of allocated disk space.
- Do not bridge `sol8` and `sol9`: each guest must see only its own router endpoint. Guest MACs may match the source clones because the TAPs stay isolated.
- The QA seed gives Alice and Bob one bearer token for each router.
- The concentrator allocates a stable managed MAC when each router first advertises `QAALICE.SNAA` or `QABOB.SNAB`. Read the address from the global directory before entering it in V4's controller.
- The Go forwarding policy allows different owners by default, unless a router is paused or either user blocks the other.

## Configuration

Configure only the copied OS/400 guests, after they reach Main Menu.

1. **V4 (Alice).** Vary controller/device `SNAB` off. Set `CHGNETA LCLNETID(QAALICE)`; keep local CP and location `SNAA`. Change controller `SNAB` to remote NETID `QABOB`, remote CP `SNAB`, adapter address equal to Bob's assigned managed MAC, and `INLCNN(*ANS)` so V4 can answer V5's session. Confirm with `DSPNETA` and `DSPCTLD CTLD(SNAB)` before varying it on.
2. **V5 (Bob).** Vary device `SNAA00` and controller `ANYTOA` off. Set `CHGNETA LCLNETID(QABOB)`; keep local CP and location `SNAB`. Change controller `ANYTOA` to remote NETID `QAALICE` and remote CP `SNAA`. In `WRKCFGL`/`QAPPNRMT`, set the remote `SNAA` entry's NETID and CP NETID to `QAALICE`, keeping local location `SNAB`. Change only the SNA host alias, to `SNAA.QAALICE.SNA.IBM.COM` at router A's IP; keep B's system hostname entry and its address. Confirm the host table, controller, and remote-location list before varying `ANYTOA` on.
3. **Host and routers.** Use host IP `10.99.4.11/32` and an on-link host route on `sol9` to reach the V5 guest's existing `10.99.4.3`. Bind router A's TCP/UDP 397 endpoint to `10.99.4.11`. Router B uses `sol8` and Bob's server-owned managed MAC toward V4. Both routers connect to the same QA WebSocket endpoint, each with its own bearer token. Publish the local CP/LU on each router.
4. **Start the session** from V5:

   ```text
   STRPASTHR RMTLOCNAME(SNAA) RMTNETID(QAALICE) LCLLOCNAME(SNAB)
   ```

## Status

- The end-to-end route reached the remote V4R4 Sign On twice. The eighth run stayed active past the former 180-second lab deadline.
- It uses the opt-in `--mptn-ws-gateway-lab` path. The ordinary `--config` runtime keeps the `[[mptn]] profile = "gateway"` path gated: native session addressing still uses the QA fixture's address, and the gateway handles one user session per run.
- The X'83' UDP completion and teardown handlers are implemented and covered by focused tests. They have not been exercised against a live OS/400 UDP exchange.
- The preserved QA router TOML files record the exact successful run but need conversion before reuse. Their `[[remote]]` entries repeat local export fields that the current loader rejects, and Bob's old `[[mptn_gateway]]` section predates the unified MPTN config. Use `[[concentrator]]` with `url`, `token`, and any needed destination selector; declare the local CP and LUs once, on `[[llc]]` or `[[mptn]] profile = "gateway"`. See [router configuration](router-config.md).

## Prepared clone state

Both cold copies booted and reached Main Menu on 2026-11-02. The original `SOLNET` guests were powered off during the copies to keep the disks consistent, then restarted from their unchanged disks. `DSPNETA` reconfirmed `SOLNET.SNAA` on V4 and `SOLNET.SNAB` on V5.

### V4 copy (Alice)

With its APPC controllers varied off, these changes succeeded:

```text
VRYCFG CFGOBJ(SNAB) CFGTYPE(*CTL) STATUS(*OFF)
VRYCFG CFGOBJ(QILANM3601) CFGTYPE(*CTL) STATUS(*OFF)
CHGNETA LCLNETID(QAALICE)
CHGCTLAPPC CTLD(SNAB) RMTNETID(QABOB) RMTCPNAME(SNAB) ADPTADR(02534E000002) INLCNN(*ANS)
```

- `DSPNETA` confirmed `QAALICE.SNAA`. `DSPCTLD SNAB` confirmed remote `QABOB.SNAB`, answer mode, and the expected Bob managed MAC.
- The live fresh QA address book later matched: the concentrator sent `QABOB.SNAB` to Alice's router as `02:53:4e:00:00:02`, V4's configured adapter address.
- An opt-in active-XID probe on isolated `sol8` reached LLC2 contact. Alice answered the null XID, negotiated XID3, and sent SABME to Rust; the probe answered UA. The probe stopped before any application session. Alice's `SNAB` controller and device were varied off afterward.

### V5 copy (Bob)

`CHGNETA` accepted the NETID change only after `ANYTOA` and the automatically created virtual APPN controller `QAPEND0001` were varied off. These changes then succeeded:

```text
CHGNETA LCLNETID(QABOB)
CHGCTLAPPC CTLD(ANYTOA) RMTNETID(QAALICE) RMTCPNAME(SNAA)
RMVTCPHTE INTNETADR('10.99.4.10')
ADDTCPHTE INTNETADR('10.99.4.11') HOSTNAME(SNAA.QAALICE.SNA.IBM.COM)
```

- `CHGCFGL TYPE(*APPNRMT)` gave the V5R4 entry screen. The existing `SNAA` row was edited to remote NETID `QAALICE`, local location `SNAB`, remote CP `SNAA`, and CP NETID `QAALICE`.
- `DSPNETA`, `DSPCTLD ANYTOA`, the configuration-list screen, and `CFGTCP` option 10 confirmed the new values. The system hostname entry was kept.
- `QAPEND0001` and `ANYTOA` were then varied on.
- The IBM [AnyNet setup guide](https://www.ibm.com/support/pages/setting-ibm-anynet-os400-system) describes the `location.NETID.SNA.IBM.COM` host alias and its relation to `QAPPNRMT`.

### Host route

The source `SOLNET` V5 guest also uses IP `10.99.4.3`, on a different TAP. The host uses a source policy route for Bob's copied guest instead of replacing the source guest's main-table route:

```sh
sudo ip addr add 10.99.4.11/32 dev sol9
sudo ip route add 10.99.4.3/32 dev sol9 src 10.99.4.11 table 109
sudo ip rule add pref 1009 from 10.99.4.11/32 lookup 109
```

`ip route get 10.99.4.3 from 10.99.4.11` selected `sol9`; the unchanged `.10` source selected `sol7`. Two source-pinned pings to Bob's guest succeeded. The TAPs stay outside any bridge.

## First Bob-initiated management probe

An opt-in Rust TCP62 listener on `10.99.4.11:397` accepted only the Bob guest's `10.99.4.3` source. Captures stay private, outside the repository.

1. **Unqualified `STRPASTHR RMTLOCNAME(SNAA)`:** returned `Route to specified location not found` before any TCP/397 packet. Both `SNAA` devices were active, and no `QAPPNLCL` list shadowed the target.
2. **NETID-qualified**, same guest configuration:

   ```text
   STRPASTHR RMTLOCNAME(SNAA) RMTNETID(QAALICE) LCLLOCNAME(SNAB)
   ```

   Bob sent a 228-byte SNASVCMG TCP62 Connect to `10.99.4.11:397`. The listener rejected a previously unobserved guarded token flag before its positive response, so the guest reported APPC failure `0009000000000000`. This proves explicit remote NETID selection reaches the router from the prepared V5 clone. It does not prove a completed management session.
3. **Third probe**, after the guarded token parser accepted Bob's observed variant. The TCP62 management exchange completed:
   - Bob sent a 228-byte SNASVCMG Connect and received a 189-byte positive response.
   - Bob sent a 47-byte CNOS record and received a 35-byte AcceptedPending reply.
   - The peers exchanged 11-byte BIS records. Bob sent a correlated 37-byte management UNBIND before FIN.
   - Bob opened a second TCP/397 session and sent a 228-byte user Connect. The management-only listener rejected it by design, and Bob reported APPC failure `68268002000032FE`.
   - The private capture has 22 packets and no UDP datagrams.

   This proves the copied V5 guest can initiate cross-NETID AnyNet management and reach user Connect. It does not establish the WebSocket or LLC2 route.

## First combined WebSocket gateway runs

The QA concentrator authenticated Bob and Alice as separate router owners, and delivered its managed binding for `QABOB.SNAB` to Alice as `02:53:4e:00:00:02`. A virtual native management probe through the WebSocket concentrator reached the passive V4 Alice guest. It completed SNASVCMG BIND, CNOS/IPR/BIS, and the correlated management UNBIND response.

- **Run 1:** Bob sent an autonomous user Connect retry before the manual pass-through trigger. The router rejected that unexpected order.
- **Run 2:** reached Alice's positive user BIND response with TH/RH `2f0002020000 eb8500`, an observed V4R4 response variant.
- **Run 3** (corrected): missed a short idle LLC window by about one second; Alice disconnected before Bob's first TCP SYN. Prefilling the NETID-qualified `STRPASTHR` and pressing Enter as soon as the TCP listener was ready removed that gap.
- **Run 4:** Bob's user Connect reached V4 Alice. Alice returned a positive user BIND response, and the router queued the positive TCP62 Connect response. The router forwarded Bob's first FMH-5 Attach to Alice, then stopped on Alice's first 12-byte native pacing PIU (`2f0002020000 830100 000003`) with `native pacing response must be handled locally`. Bob reported APPC failure `E01A8002000032FE`; remote Sign On was not reached. Captures: `/tmp/snusnu-cross-netid/combined4-sol9.pcap` and `combined4-sol8.pcap` (13 and 70 packets, zero capture drops). The next step was to consume that pacing response locally and continue the user session.
- **Run 6:** consumed Alice's first 12-byte pacing IPR and reached a live V4 target session. Alice's `SNAB` controller and devices became active, with mode `BLANK` shown as `ACTIVE/TARGET *PASSTHR`. Bob's console selected virtual device `QPADEV0001` on Alice's system but stayed at pass-through initialization until APPC timeout `E01A8002000032FE`; no remote Sign On appeared. The wire trace narrowed the stall: after Alice's 82-byte FMD response, Rust sent a nine-byte empty native IPR `2f0002020000830100` and a nine-byte positive response. In the successful direct V4R4 baseline, the originator instead sent a 12-byte IPR `2f0002020000830100000006` before the destination produced its display record; the positive response matched. The missing three-byte pacing grant became the next question. Captures: `combined6-sol9.pcap` and `combined6-sol8.pcap` in the lab directory (18 and 109 packets, zero capture drops).
- **Run 7:** used the adaptive 12-byte native IPR grant. Bob's NETID-qualified `STRPASTHR` traversed its AnyNet TCP/397 connection, Rust router A, the QA concentrator WebSocket, Rust router B, and Alice's LLC2 link. Bob displayed Alice's remote `Sign On` screen (`System S1012345`, virtual display `QPADEV0001`). No credentials were entered. Captures: `combined7-sol9.pcap` and `combined7-sol8.pcap` (13 and 97 packets, zero capture drops). This verified the cross-NETID route through the first remote display; authenticated sign-on and normal session teardown remained to be checked. The router used a bounded 180-second lab timeout, so a follow-up holding the session open was planned.
- **Run 8:** used a router build that keeps an established user session open. The same pass-through reached Alice's remote `Sign On` again on Bob's console, with blank credentials. Captures: `combined8-sol9.pcap` and `combined8-sol8.pcap` (13 and 87 packets, zero capture drops), stopped while the guest screen and the QA concentrator/router processes kept running. At 00:22:08 UTC the Bob router process had been alive for 3 minutes 8 seconds, past the earlier 180-second deadline, and Bob still displayed Alice's remote `Sign On` with blank credentials. Both QA router processes, the concentrator, and both writable QA guests were left running.

## Multi-target gateway regression on 2026-11-02

Setup:

- The QA concentrator ran temporarily on `0.0.0.0:8081`.
- Alice's current-schema `[[llc]]` router published `QAALICE.SNAA` and received Bob's managed MAC `02:53:4e:00:00:02`.
- Bob's opt-in MPTN gateway used one `10.99.4.11:397` listener and two `[[route]] destination_lu` selectors: `QAALICE.SNAA` (Alice's live route) and `QAALICE.SNAC` (deliberately absent from the QA directory). Both concentrator targets shared one WebSocket and Bob's `QABOB.SNAB` LU export.

Results:

- The first user attempt exposed an overly strict ingress check. Bob's live Connect carried a PLU-generated X'03' session instance starting with `0x24`; the validator required `0x23`. The failing 228-byte Connect is in the private capture `/tmp/snusnu-cross-netid/multi-target-bob-20261102.pcap`.
- The validator was changed to accept the generated byte while still requiring the repeated X'13' token to match. The next run logged `source_lu=QABOB.SNAB destination_lu=QAALICE.SNAA target=0`. Bob's V5R4 console reached Alice V4R4's remote **Sign On** (system `S1012345`, virtual device `QPADEV0001`) through Bob's TCP62 listener, the WebSocket concentrator, and Alice's LLC2 link. The screen stayed up for about 50 seconds before the test processes were stopped. No credentials were entered.

Verified: the live target selector for `QAALICE.SNAA`, and that an unreachable second configured target did not stop the first route from working.

Not verified: the second selector with a live OS/400 Connect (Bob has no remote-location definition for `QAALICE.SNAC`), repeated sessions on one target, and native-initiated LLC-to-MPTN routing.

Both Rust routers and the QA concentrator were stopped after the run; the isolated lab guests stay booted.

## Concentrator to local MPTN peer on 2026-11-02

Alice V4R4 on `sol8` initiated through its LLC2 router and the QA concentrator:

```text
STRPASTHR RMTLOCNAME(SNAB) RMTNETID(QABOB) LCLLOCNAME(SNAA)
```

- Bob's router used ordinary `--config` with a directed `[[route]]` from the concentrator to its local `[[mptn]] profile = "gateway"` peer at `10.99.4.3:397`. Its hosted LU was `QABOB.SNAB`; the source LU was `QAALICE.SNAA`.
- Both routers published their CP/LU exports under separate QA bearer tokens and NETIDs.
- Alice's `SNAB` controller was temporarily changed from `INLCNN(*ANS)` to `*DIAL`, keeping Bob's managed MAC `02:53:4e:00:00:02`.

The fifth live attempt reached V5R4 Bob's remote **Sign On** on Alice's TN5250 display: system `S1054504`, subsystem `QBASE`, virtual device `QPADEV0001`. The operator log records the Sign On at guest time 11:11:58. Bob's router log is `/tmp/snusnu-cross-netid/ws-reverse-bob4.log`; Alice's is `ws-reverse-alice4.log`. The log records authenticated WebSocket Open, XID3/LLC2, native SNASVCMG/CNOS and UNBIND, outbound TCP62 management, user BIND, first FMH-5 Attach, and a 524-byte display PIU. TCP `10.99.4.11:39515 → 10.99.4.3:397` stayed established while the Sign On screen was visible for over a minute. No credentials were entered.

Earlier attempts found:

- A one-slot assumption in the WebSocket native CNOS response queue. A focused fix allowed the pair of responses.
- Management UNBIND mistaken for a user BIND. The next focused fix recognized and acknowledged that UNBIND.
- With `SNAB` and `SNAB00` at `VARY ON PENDING`, Alice sent no LLC frames. Varying the controller off and on with both routers available made them `ACTIVE`.

The return-home SysReq action did **not** complete normally. Bob's router exited with `TCP62 normal data is not an FM request` after a native FM response, and Alice reported a communications failure for `SNAB00`. Normal teardown in this direction remained unverified at that point.

After the test, Alice's controller was restored to `INLCNN(*ANS)` and varied on. Both Rust routers and the QA concentrator were stopped; ports 397 and 8081 had no listeners. The isolated lab guests stay booted.

### Final return-home retest

The retest used the transport fix that correlates V5's short TCP62 FM positive response with Alice's outstanding definite-response request.

- Alice again reached Bob V5R4's **Sign On** (`S1054504`, `QBASE`, `QPADEV0001`) through LLC2, the QA WebSocket concentrator, and Bob's MPTN TCP/397 peer. The TCP session stayed established while the screen was displayed.
- A fresh QA directory assigned Bob managed MAC `02:53:4e:00:00:01`, so Alice's `SNAB` `ADPTADR` was temporarily changed from `02534E000002` to `02534E000001` for this run.
- Alice's System Request generated three FM definite-response requests. For each, Bob sent native IPR and forwarded V5's `RH 83a000` positive response over the WebSocket, and Alice acknowledged that response on LLC2. The bounded `sol8` capture records request sequence numbers `0003`, `0004`, and `0005` and the matching LLC receive acknowledgments.
- Bob's router stayed running and no communications failure appeared.
- On Alice's local System Request menu, option `2` (End previous request) returned to its Main Menu with `Last request at level 3 ended.` Options `11` and `15` returned to the remote Sign On and did not end the pass-through request.

Private evidence: `/tmp/snusnu-cross-netid/ws-reverse-bob-final.log`, `ws-reverse-alice-final.log`, `ws-reverse-final-sol9.pcap` (43 packets), and `ws-reverse-sysreq-sol8.pcap` (24 packets). Both captures had zero drops.

Cleanup: Alice's `SNAB` was restored to `INLCNN(*ANS)` and `ADPTADR(02534E000002)`, verified by `DSPCTLD`. Both Rust routers and the QA concentrator were stopped, with no listeners on ports 397 or 8081. The isolated lab guests stay booted. No remote sign-on credentials were entered.

## One configured Bob gateway, both initiation directions

Setup on 2026-11-02:

- Bob's V5R4 router: one `[[mptn]] profile = "gateway"`, one `[[concentrator]]`, and one bidirectional `mptn_lu62` route with `user_tp_hex = "30f0f0f5"`.
- QA concentrator on `0.0.0.0:8081`, with Alice's V4R4 router attached over LLC2.
- A fresh QA directory assigned Bob the managed MAC `02:53:4e:00:00:01`.

Sequence:

1. Bob initiated `STRPASTHR RMTLOCNAME(SNAA) RMTNETID(QAALICE) LCLLOCNAME(SNAB)` and reached Alice's remote Sign On (`S1012345`, `QPADEV0001`) through TCP62, Bob's shared WebSocket, the concentrator, and Alice's LLC2 link.
2. Alice initiated `STRPASTHR RMTLOCNAME(SNAB) RMTNETID(QABOB) LCLLOCNAME(SNAA)` and reached Bob's remote Sign On (`S1054504`, `QPADEV0001`) through the reverse path.
3. After Alice ended that request, Bob initiated again and reached Alice's Sign On **without restarting Bob's router**.

Sessions 2 and 3 and the router recovery between them are recorded in `/tmp/snusnu-cross-netid/bob-duplex-reverse.log`.

Teardown gaps:

- The reverse session's native teardown sends a normal-flow DFC BIS request (`RH 4b9100`, RU `70`). In this run the converter expected an FM request and raised `later native PIU is not an FM request`. Bob's router logged the session error, recreated its circuit, and stayed available. The [IBM SNA Formats reference](https://vtda.org/docs/computing/IBM/Other/SNA/GA27-3136-7_SystemsNetworkArchitecture_Mar87.pdf) identifies DFC RU `70` as Bracket Initiation Stop (BIS).
- Alice's dial controller briefly reopened an idle native link before it was varied off.
- The earlier Bob-initiated session stayed attached after the local return-home action. Varying Bob's `ANYTOA` controller off closed TCP62 and exposed an unsupported TCP62 UNBIND shape. The router now treats that peer protocol failure as a circuit failure and retries, instead of exiting.

This run proves sequential initiation in both directions and Sign On. It does not prove clean protocol shutdown or concurrent opposite-direction sessions.

Cleanup: Alice's `SNAB` controller was restored to `INLCNN(*ANS)` and its original `ADPTADR(02534E000002)`, then varied on. Bob's `ANYTOA` was varied on. Both Rust routers and the QA concentrator were stopped; ports 397 and 8081 had no listeners. No remote sign-on credentials were entered.

## Automatic discovery and EE gateway retest, 2026-11-03

The automatic runtime used one concentrator-assigned NETID per owner: `QAALICE.SNAA` on V4R4 LLC2 and `QABOB.SNAB` on V5R4 TCP62 or EE.

- Neither router needed configured local CP/LU hints for the successful TCP62 and EE sessions.
- Each carrier verified its adjacent peer and updated the shared local route registry.
- The concentrator's assigned NETID filtered each router's publication. It did not block a local route in another NETID.

V5 to V4:

1. With no live Bob route advertised yet, V4 Alice dialed the server-owned Bob proxy MAC `02:53:4e:00:00:01`. Rust answered null XID and XID3, established LLC2, and published the verified Alice CP/LU. The idle route stayed available after the first user session.
2. V5 Bob initiated a TCP62 pass-through: Bob Rust → QA concentrator → Alice Rust → V4 LLC2. It displayed V4's remote Sign On (`S1012345`, `QPADEV0001`).
3. A second V5 attempt used EE instead of TCP62 and reached the same V4 Sign On. The EE router also carried one successful V5 APINGD round trip to the embedded concentrator responder; the guest reported 31 ms.

V4 to V5 (V4 LLC2 → QA → V5 EE):

1. The first attempt reached V5's positive user BIND response after external SNASVCMG management, CNOS and BIS. Rust rejected a pacing mode bit in that response.
2. After the focused parser fix, Alice initiated again. QA opened circuit `b38611ed` (prefix), and at 18:23:36 UTC Alice's V4 console displayed Bob V5R4's remote Sign On. This proves the reverse gateway path through the first display, including the external management and user BIND exchanges.

EE → LLC2 request end closed its QA circuit. Later short native UNBIND and source-close fixes were tested with a controlled same-link return, described below. These first-display successes alone do not prove teardown, simultaneous sessions, or every carrier combination.

The automatic runner also leases a verified LLC dialout carrier when a local MPTN ingress selects it, and releases the lease after the session while keeping the local discovery proof. A standalone live test of that path is recorded below.

The QA concentrator was left listening on `0.0.0.0:8081` for inspection. It used a persistent QA database, so router IDs, tokens and managed MAC bindings survived restarts. Private guest screens, router logs and packet captures stay outside the repository.

## Standalone automatic TCP62 to LLC, 2026-11-03

One standalone Rust router; no Go concentrator or WebSocket connection took part.

- **19:07:34 UTC, V5R4 Bob → V4R4 Alice over TCP62:** the router reached Alice through its local LLC2 attachment, and Alice's remote Sign On (`S1012345`, `QPADEV0001`) appeared on Bob's console. The router selected the unique verified LLC CP learned from Alice's dialout XID3; it did not need an exact LU hint before opening the local call. The exact destination LU was added to the local registry only after Alice's positive user BIND. This is a live test of automatic local MPTN→LLC selection and of the verified LLC carrier lease.
- **19:11 UTC, V4R4 Alice → V5R4 Bob over TCP62:** through the same router; reached Bob's remote Sign On.

These two calls establish both local MPTN↔LLC initiation directions through the first display. A local MPTN↔MPTN session remains a separate acceptance test.

Code and test status:

- The Rust tree has focused tests for short native UNBIND and source-close handling. A later controlled close and reverse session verified native user UNBIND and retention of the same LLC adjacency, as recorded below.
- Multiple EE attachments and their bounded session event bridge are code-gated. An in-process test exercised EE↔EE BIND/result, bidirectional information and credit, UNBIND, and selective destination loss while another EE pair stayed open. No two-EE guest session through that bridge has been observed yet.
- Local MPTN↔MPTN and MPTN→EE event-path tests pass, including BIND/data/credit/close handling. Neither has a live two-peer guest result yet.
- The cold LU guard withholds a guessed LLC destination when another verified CP in the NETID makes it ambiguous.

## Standalone automatic LLC2 and EE, 2026-11-03

One standalone Rust router; no concentrator or WebSocket hop.

- **19:16:06 UTC:** V4R4 Alice initiated from LLC2 to V5R4 Bob over EE and reached Bob's remote Sign On.
- **19:32:13 UTC:** Bob initiated from EE through the same router to Alice's LLC2 peer and reached Alice's remote Sign On. The EE gateway borrowed Alice's already verified LLC dialout adjacency; it did not need a new XID/controller cycle.

These two calls establish both local EE↔LLC initiation directions to the first display. They do not prove normal teardown, repeated or simultaneous user sessions, local EE↔MPTN, or a two-EE guest session.

## QA same-link close and immediate reverse use, 2026-11-03

On master `ef8c033`:

1. Bob V5R4 initiated EE → Bob Rust → QA concentrator → Alice Rust → Alice V4R4 LLC2 and reached Alice's remote Sign On.
2. Bob's controlled `ENDJOB` closed QA circuit `6ac65e7c` (prefix) at 19:52:53.851 UTC. The Alice router returned the **same** verified LLC carrier, ID `4`, to its local discovery owner.
3. About 10 ms later the Alice watcher initiated reverse `STRPASTHR` on that carrier. No new XID or SNASVCMG management exchange occurred. QA circuit `4c80e742` (prefix) received a positive user BIND response, and Alice displayed Bob V5R4's remote Sign On (`S1054504`) at about 19:52:54 UTC.
4. At 19:54:12 UTC, Alice's controlled `ENDJOB` closed reverse QA circuit `4c80e742`. Native user UNBIND completed, and the same verified LLC adjacency stayed available.

This verifies immediate reverse reuse after Bob's source close and the native teardown of that reverse session, with the completed management proof retained.

- The guest sent an idle LLC DISC roughly 32 seconds after the first carrier return. This can limit later reuse even when the router keeps its route. Account for this guest timer when testing repeated sessions.
- QA stays available on `0.0.0.0:8081` so its logs and state can be inspected.
