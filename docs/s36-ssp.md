# Configuring a System/36 (SSP) for snusnu

This page shows how to configure an IBM System/36 running SSP for snusnu, with an
APPC subsystem (LEN) or an APPN subsystem. The values were set up and traced on
SSP 7.5 running on [SIM/36](https://github.com/friedkiwi/sim36) (Advanced/36
model) against a local QA concentrator on 2026-12-17. The line member and APPC
steps follow SC21-9082-3, the release 5 communications manual, and apply to real
System/36 hardware as well. The APPN displays were seen on SSP 7.5 only; earlier
releases may differ. The SIM/36 line settings apply only to SIM/36.

> **Status, 2026-12-18.**
>
> - **Two System/36s, one primary and one secondary,** hold APPC sessions
>   with each other through the concentrator.
> - **A System/36 and snusnu's own services (`SNUSNU.PING`)** work with
>   the concentrator in production (v0.4.3 or later). APING from SSP 7.5
>   BASIC runs repeatedly on one session, including after a program ends
>   abnormally or uses `$$FAIL`. An older concentrator resets the circuit.
> - **A System/36 and a system on a LAN behind sna_router** need
>   sna_router 0.4.1 or later and a current SIM/36. This has not been run
>   end to end yet.
> - **SSP 5.1** as distributed cannot start APPC conversations. The link,
>   BIND and CNOS come up, but the evoke ends with ICF return code 80C1:
>   the SSP-ICF APPC module `$IRMAP` is not installed. Use a release that
>   has it, such as 7.5.
>
> See [What works today](#what-works-today) and [Not yet supported](#not-yet-supported).

Sources:

- SC21-9082-3, *Using System/36 Communications* (June 1987), on
  [bitsavers](https://bitsavers.org/pdf/ibm/system36/). Chapter 3 covers the
  line member, chapter 6 ENABLE, chapter 9 the APPC subsystem. These are cited
  below as "SC21-9082-3 p. n".
- SSP's own CNFIGICF displays and help text, for the APPN displays. The SSP
  APPN manual, *Advanced Peer-to-Peer Networking Guide* (SC21-9471), is not on
  bitsavers.
- GC38-7026-00, *An Overview - Advanced Peer-to-Peer Networking* (August 1988),
  an IBM technical bulletin on the System/36 APPN feature.
- SNA Formats GA27-3136-12 for the decoded XID3 and BIND fields.

The wire captures and field decodes are recorded in the sim36 research notes
(`docs/s36/comms/appn-vs-len-on-the-wire-2026-12-17.md` in the research repo).

## Names

Snusnu routes on network-qualified names, `NETID.NAME`
(see [OS/400 SNA names](os400-sna-names.md) for the general model).

| Name | Where it comes from | Example |
| --- | --- | --- |
| NETID | Assigned by the concentrator to your router token. Shown on the router page; SIM/36 logs it in the `welcome` line. | `QAALICE` |
| Local location name | CNFIGICF display 22.0. It is also the System/36's CP name. | `SIM36` |
| CP name | APPN: the Network ID (22.0) and the local location name, sent in the XID3. APPC: not sent; SIM/36 takes it from `snusnu-cp`. | `QAALICE.SIM36` |
| Remote system name | CNFIGICF display 12.5, in the line member. It must be the partner's CP name without the NETID. For snusnu's own services it is `SVC` (from `SNUSNU.SVC`). | `SVC` |
| Remote location name | CNFIGICF display 29.0. The partner LU's name, without the NETID. | `PING` |

The remote system name must equal the CP name in the partner's XID3. The SSP
manual says so for APPN (SC21-9082-3 p. 3-18: "For APPN, this name must match
the control point name at the remote system"). SSP 7.5 enforces it for APPC as
well. Snusnu's services answer with `SNUSNU.SVC`, so the remote system is `SVC`.

## The SIM/36 line

```
set line1 snusnu-token env:SNUSNU_TOKEN
set line1 snusnu-cp NETID.SIM36
set line1 snusnu-partner SNUSNU.PING
```

- `snusnu-cp` is the System/36's CP name in your NETID. With APPC it is
  required: SSP's APPC XID3 has no CP name, and SIM/36 publishes the
  System/36's route under `snusnu-cp`. With APPN the XID3 names the CP, and
  SIM/36 uses that name instead. The CP is published only if it is in the
  assigned NETID.
- An XID3 without a CP name is valid SNA from a LEN node. Snusnu's local
  services accept it, and take the CP name from the authenticated route.
  Router-to-router circuits pass it through unchanged.
- `snusnu-partner` is the name the line calls when SSP starts the link.
  `SNUSNU.PING` reaches the concentrator's own service, whose CP is
  `SNUSNU.SVC`.
- One line carries one call. To reach partners that are not behind
  `SNUSNU.SVC`, see [Other partners](#other-partners).

See SIM/36's `docs/snusnu-link.md` for the token, URL and trace settings.

## The line member

Run `CNFIGICF`. Create member `APPCLINE` in a library (the example uses
`#CNFGLIB`). Answer:

| Display | Prompt | Value | Reference |
| --- | --- | --- | --- |
| 2.0 | Member type | 3 (SNA) | |
| 4.0 | SNA member type | 2 (SNA/SDLC line member) | SC21-9082-3 p. 3-11 |
| 4.0 | Will APPC or APPN be used? | Y | p. 3-11 |
| 12.0 | Data link protocol | 1 (Primary) | p. 3-12: APPC or APPN primary subsystems use Primary |
| 12.0 | Line type | 1 (Nonswitched) | p. 3-13 |
| 12.0 | Local system's station XID | any value, e.g. `05D01` | p. 3-15. The block ID is always 03E. |
| 12.5 | Remote system name | `SVC` | p. 3-18 |
| 13.0 | Remote system type | 2 (Peer) | p. 3-19 |
| 13.0 | Remote system's station address | `01` | p. 3-20 |
| 13.0 | Remote system's block ID | `FFF` | p. 3-20 |
| 13.0 | Remote system's station XID | `12345` | p. 3-21 |

The block ID and XID must match the node ID in the partner's XID3. Snusnu's
`SNUSNU.SVC` sends node ID `FFF12345`. The System/36 is the primary station and
uses normal response mode (SNRM). It never sets the ABM bit in its XID3.

## The APPC subsystem (LEN)

Create member `APPCSUBS`:

| Display | Prompt | Value | Reference |
| --- | --- | --- | --- |
| 4.0 | SNA member type | 1 (SNA subsystem member) | p. 9-5 |
| 21.0 | Subsystem type / line member | 6 (APPC) / `APPCLINE` | p. 9-6 |
| 22.0 | Local location name | `SIM36` | p. 9-7 |
| 29.0 | Create remote location / remote system | `PING` / `SVC` | p. 9-9 |
| 30.0 | Activate location at ENABLE? | Y | p. 9-12 |
| 41.0 | Single-session location? / Stay operational? | N / Y | p. 9-14 |
| 42.0 | Session groups | `*BLANK` (default), add others as needed | p. 9-15 |

Display 22.0 prompts for a Network ID only when the remote system type is Host
(p. 9-8). With a Peer remote system, APPC sends no NETID: the XID3 carries no CP
name, and BINDs carry unqualified LU names.

Enable and start a session group:

```
ENABLE APPCSUBS,#CNFGLIB,1
STRTGRP PING
```

`ENABLE` opens the line, exchanges XID3s and contacts the station. `STRTGRP`
sends the SNASVCMG BIND.

This is the end-node arrangement in SC21-9082-3 pp. 9-20 to 9-22 ("Defining End
Nodes in an APPN Network"). Every remote location the System/36 talks to is
defined under remote system `SVC`, the adjacent node, which routes the
sessions on.

## The APPN subsystem

The APPN displays are not in SC21-9082-3. The prompts below are as SSP 7.5
shows them.

Create member `APPNSUBS`:

| Display | Prompt | Value |
| --- | --- | --- |
| 21.0 | Subsystem type | 7 (APPN). No line member is asked here. |
| 22.0 | Local location name | `SIM36` |
| 22.0 | Network ID | your NETID, e.g. `QAALICE` |
| 28.0 | Option | 1 (Define locations in non-networking nodes) |
| 28.0 | Line member name | `APPCLINE` (shown after the option is entered) |
| 29.0 | Create remote location / remote system | `PING` / `SVC` |
| 30.0, 41.0 | Send alerts / single-session / stay operational | N / N / Y |
| 28.0 | Option 5 (session groups) | `#BATCH`, `#BATCHSC`, `#INTER`, `#INTERSC` and `*BLANK` are predefined |

The Network ID on 22.0 must be the NETID the concentrator assigned to your
token. The System/36 sends `NETID.LOCATION` as its CP name, and SIM/36 does not
publish a CP outside the assigned NETID.

Display 28.0's help text distinguishes option 1, "locations in nodes that will
not perform intermediate routing, directory services, or route selection
services", from option 2, "locations in nodes that will perform intermediate
routing". **Use option 1 for `SVC` today.** The System/36 APPN node always
presents itself as a network node with CP-CP sessions. If `SVC` is defined
under option 2, SSP requires the partner's XID3 to claim network-node status
as well. Snusnu's `SVC` does not on this link, so SSP rejects the XID with
negotiation error byte 8, bit 9 and disconnects. With a partner that does claim
it, SSP opens a CPSVCMG (CP-CP) session at once, which snusnu does not serve on
this link.

Enable with the line member as the sixth parameter (SC21-9082-3 p. 6-3: the
line member name "is only valid for APPN"):

```
ENABLE APPNSUBS,#CNFGLIB,1,,,APPCLINE
STRTGRP PING
```

What changes on the wire compared with APPC:

- The XID3 carries the CP name (`0E F4 NETID.SIM36`) and the adjacent link
  station name (`0E F7 SVC`). It claims network node, CP services and CP-CP
  sessions (byte 9 = `F4`) and adaptive BIND pacing (byte 10 = `C0`). The link
  is still NRM primary, without the ABM bit.
- BINDs are extended. The fixed part is the same as APPC's except byte 7
  (`B3`, control vectors present) and byte 9 (`80`, adaptive pacing). They add
  the network-qualified PLU name in user data, an FQPCID (`X'60'`), the COS
  `#CONNECT` (`X'2C'`) and a one-hop RSCV (`X'2B'`). The PLU and SLU name fields
  stay unqualified (`SIM36`, `PING`).

## Other partners

None of these has been run. They follow from the manuals and from how the
System/36 behaved with `SVC`.

- **Snusnu's `SNUSNU.PING`.** Remote location `PING` in remote system `SVC`, as
  above. Neither SC21-9082-3 nor the SSP procedures summary (SC21-9024-5)
  lists an APING command. `STRTGRP` shows whether sessions come up; an
  application program can then allocate a conversation.
- **Another System/36 through the concentrator.** This one has been run; see
  [Two System/36s](#two-system36s).
- **An AS/400 or IBM i.** Same pattern. The remote location name is the IBM i
  `LCLLOCNAME` (OS/400 calls it the default local location; p. 9-10 gives the
  System/38 equivalent, `LCLLU`). Use a session group that names an existing IBM i
  mode, such as `#INTER` or `BLANK`. The IBM i sees the System/36 as an LU in
  your NETID.
- **A host (CICS/VS, VTAM).** The remote location name is the CICS `APPLID`
  (p. 9-10), and the session group is the CICS `MODENAM` (p. 9-16). A host
  usually attaches the System/36 as remote system type Host (display 13.0) with
  a station address and IDNUM set in the NCP/VTAM PU definition (pp. 3-14,
  3-15). Through snusnu the adjacent node is `SVC`, so keep the Peer
  definition, and set display 22.0's Network ID to your NETID.

## Two System/36s

Two System/36s talk to each other directly. The circuit runs from one
System/36's router to the other's, and the concentrator relays it without
inspecting it. Snusnu's `SVC` is not involved, and any concentrator works.

The SIM/36 gate `snusnu_s36_pair` runs exactly this setup with the values
below. In that run:

- both guests start from the same SSP 7.5 volume;
- the routers are QA routers `QAALICE` and `QABOB`;
- the APPC subsystem `APPCSUBS` is on line member `APPCLINE` on both sides.

| | System/36 A (primary) | System/36 B (secondary) |
| --- | --- | --- |
| 12.0 Data link protocol | 1 (Primary) | 2 (Secondary) |
| 12.0 Line type | 1 (Nonswitched) | 1 (Nonswitched) |
| 12.0 Local station address | (not asked) | `01` |
| 12.0 Local station XID | `05D02` | `05D01` |
| 12.5 Remote system name | `REMSYS` | `REMSYS` |
| 13.0 Remote system type | 2 (Peer) | 2 (Peer) |
| 13.0 Remote station address | `01` (B's local address) | (not asked) |
| 13.0 Remote block ID | **`03E`** | **`03E`** |
| 13.0 Remote station XID | `05D01` (B's local XID) | `05D02` (A's local XID) |
| 22.0 Local location name | `RMTLOC` | `LOCLOC` |
| 29.0 Remote location / remote system | `LOCLOC` / `REMSYS` | `RMTLOC` / `REMSYS` |
| SIM/36 `snusnu-cp` | `QAALICE.RMTLOC` | `QABOB.LOCLOC` |
| SIM/36 `snusnu-partner` | `QABOB.LOCLOC` | (none: B waits to be called) |

- **Block ID.** Every System/36 sends block ID 03E in its XID3. The remote
  block ID on each side must therefore be 03E. Otherwise SSP rejects the
  partner's XID3 with negotiation error CV `X'22'`.
- **XIDs.** Each side's remote station XID must be the other side's local
  station XID.
- **Order.** Enable B first (`ENABLE APPCSUBS,#CNFGLIB,1`), then A. A's XID3
  opens the circuit to `QABOB.LOCLOC` and contacts B. `STRTGRP LOCLOC` on A
  then carries all of these over the circuit:
  - the SNASVCMG BIND;
  - CNOS;
  - the user-session BINDs, in both directions.

  `STATUS APPC,LOCLOC` shows `*BLANK Started`.
- **SIM/36 version.** SIM/36 needs the SDLC secondary fixes from sim36
  PR #55: the XID taken from the line open, the station address from PL+24,
  and the contact read order.

## What works today

These results come from running SSP 7.5 on SIM/36, with sim36 PR #55,
against a local QA concentrator. "Before" means a concentrator without
back-level LEN support (snusnu d5a43d5); "with LEN" means one with it.

| Step | APPC, before | APPC, with LEN | APPN (`SVC` as non-networking node), with LEN |
| --- | --- | --- | --- |
| System/36 to System/36 (above): XID3, SNRM, SNASVCMG BIND, CNOS, user sessions | yes | yes | not run |
| `SNUSNU.PING`: concentrator accepts the XID3 and link activation | no: no ABM bit, no CP name | yes | yes in synthetic tests; not run with a guest |
| `SNUSNU.PING`: SNASVCMG BIND accepted, RSP(BIND) accepted by SSP | no | yes | synthetic tests only |
| `SNUSNU.PING`: CNOS from SSP accepted | no | yes | not run |
| `SNUSNU.PING`: user-session BIND (mode blank) | no | yes | not run |

Several System/36 forms differ from OS/400's, and all of them are valid
SNA. snusnu's `docs/len-and-back-level-sna.md` cites the SNA books for each
one. With back-level LEN support, the local services accept them all:

- an NRM XID3 without the ABM bit, and, for APPC, without a CP name;
- a non-extended BIND with unqualified PLU and SLU names. The response is
  non-extended, echoes the names, and echoes the session instance identifier
  with format `X'00'`;
- a fixed part that differs from OS/400's in bytes 6, 7, 9, 23 and 24: no BIND
  queuing, half-duplex flip-flop with the primary speaking first, and a
  confirm-only sync level;
- a CNOS request with an empty mode name and the reserved target-drain bit set.

Before, the concentrator logged only "unsupported management BIND". Now a
refused BIND names the field that failed, for example "BIND byte 24 =
X'22': parallel sessions without CNOS support".

## Not yet supported

- **The System/36 as an APPN network-node partner** (display 28.0, option 2).
  The System/36 then requires the partner to claim network node, and opens
  NN-to-NN CP-CP sessions (CPSVCMG, COS `#CONNECT`). Snusnu's local services
  are not a network node and serve no CPSVCMG session. Use option 1.
- **An SDLC System/36 reaching a partner on an LLC (ABM) link through
  sna_router.** Each side now rewrites the XID3 link fields for its own link
  (see `docs/websocket-protocol.md`, "Link fields in a relayed XID3"):
  sna_router 0.4.1 or later for the LAN, SIM/36 with sim36 PR #62 for the
  SDLC line. SIM/36 also marks its routes native-only, so a LAN guest calls
  the System/36 on a native circuit. Not yet run end to end.
- **A System/36 reaching a partner on Enterprise Extender through
  sna_router.** sna_router 0.4.6 or later carries the System/36's sessions to
  an EE guest (`docs/automatic-routing.md`, "Native-only CPs"). Covered by
  synthetic tests; not yet run end to end.
- **A System/36 reaching a partner on AnyNet (MPTN) through sna_router,** and
  an EE partner calling the System/36 first.
- **The APPN SNASVCMG path to `SNUSNU.PING`.** It is covered by synthetic tests: the APPN XID3, and the extended BIND with unqualified names,
  `X'60'`, `X'2C'` and `X'2B'`. It has not yet been run with an APPN guest.
