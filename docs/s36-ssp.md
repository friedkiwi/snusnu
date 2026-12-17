# Configuring a System/36 (SSP) for snusnu

This page shows how to configure an IBM System/36 running SSP for snusnu, with an
APPC subsystem (LEN) or an APPN subsystem. The values were set up and traced on
SSP 7.5 running on [SIM/36](https://github.com/friedkiwi/sim36) (Advanced/36
model) against a local QA concentrator on 2026-12-17. The line member and APPC
steps follow SC21-9082-3, the release 5 communications manual, and apply to real
System/36 hardware as well. The APPN displays were seen on SSP 7.5 only; earlier
releases may differ. The SIM/36 line settings apply only to SIM/36.

> **Status, 2026-12-17.** A System/36 does not complete a session with snusnu
> yet. The guest gets as far as XID3, link activation and its first BIND, and
> then the concentrator resets the circuit (see [What works today](#what-works-today)).
> Snusnu is being changed to accept System/36 SNA natively. Until those changes
> land, treat this page as the configuration to use, not as a verified recipe.
> Each step says what was verified and how.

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
  required, because SSP's APPC XID3 has no CP name. With APPN the XID3 names
  the CP and SIM/36 uses that name instead. The CP is published only if it is
  in the assigned NETID.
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
- **Another System/36 through the concentrator.** Define the other System/36's
  local location name as a remote location under remote system `SVC`, exactly as
  for `PING`. The adjacent node routes the session, so `snusnu-partner` stays
  `SNUSNU.PING` (the call goes to `SNUSNU.SVC`). The partner's session group
  names must match (p. 9-16). This depends on snusnu routing System/36 sessions
  beyond `SVC`. That is part of the pending snusnu changes.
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

## What works today

Verified by running SSP 7.5 on SIM/36 against a QA concentrator built from
snusnu `master` (c17d023):

| Step | APPC | APPN (`SVC` as non-networking node) |
| --- | --- | --- |
| Line opens, circuit to `SNUSNU.PING` opens | yes | yes |
| Concentrator accepts the System/36 XID3 | no: no ABM bit | no: no ABM bit |
| Concentrator accepts link activation (SNRM) | no: the XID3 names no CP | yes, once the ABM check is relaxed |
| With those checks relaxed locally: station contacted, subsystem enabled | yes | yes |
| `STRTGRP PING`: SNASVCMG BIND sent | yes | yes |
| Concentrator accepts the BIND | no | no |

The relaxed concentrators were local test builds only. For APPC they skipped
the ABM and CP-name checks; for APPN, only the ABM check.

The concentrator logs "unsupported management BIND" for the SNASVCMG BIND. Its
BIND checks were written against OS/400, and this BIND differs from OS/400's
in several places, so the log does not say which difference caused the reset:

- the fixed part differs in bytes 6, 7, 9, 23 and 24: no BIND queuing,
  half-duplex flip-flop with the primary speaking first, and a confirm-only
  sync level;
- the PLU and SLU name fields are unqualified;
- under APPC, there is no FQPCID.
