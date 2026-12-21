# LEN nodes, NRM links and back-level BINDs

snusnu's local SNA services (`SNUSNU.PING`, the printer and RWS services)
terminate XID3, FID2 and LU 6.2 themselves. Their first checks were written
against IBM i V4R4 traffic and refused anything that did not look like it.
Several of those refusals were not SNA rules. The System/36 showed this:
SSP's APPC is a back-level LEN node on an SDLC link. Its traffic is valid
SNA, but the services refused it. This page records what the architecture
allows, with sources, and what snusnu now accepts.

Sources:

- **FMT**: *SNA Formats*, GA27-3136-20.
- **APPN**: *SNA APPN Architecture Reference*, SC30-3422-04.
- **LU62**: *SNA LU 6.2 Reference: Peer Protocols*, SC31-6808-02.
- **S36**: *System/36 Using System/36 Communications*, SC21-9082-3.

## XID3

| Field | What the architecture says | snusnu before | snusnu now |
| --- | --- | --- | --- |
| Byte 19 bit 1, ABM support | The link is either balanced (ABM) or normal response mode (NRM). Both ends must agree, and a mismatch is reported with CV X'22' X'10160010' (FMT 3.2, byte 19: "XID sender is using ABM on this link"). | Required ABM from both sides. | A service has no data link of its own, so it takes the partner's mode and echoes it (`xid3.SetABM`). |
| Byte 19 bits 2-3, link station role | A fixed primary is valid against a secondary or negotiable partner (APPN 2.9.2.8.1, Figure 9-60). S/36: "if the System/36 is the primary, the partners must be secondary or negotiable" (S36). | Did not check. | Unchanged. A fixed role against the same fixed role is refused. |
| Bytes 8-9, exchange state 00 | 00 means the node does not support the negotiation-proceeding exchange. Back-level LEN nodes send it, and the receiver goes on as if negotiation were proceeding (APPN 2.9.5.1). | Accepted. | Accepted. |
| CV X'0E' type F4, CP name | Back-level LEN nodes may leave it out (APPN 2.9.5.7.1, Figure 9-5 note 3). The receiver then uses the system-defined adjacent CP name (APPN 2.9.11.4, VALIDATE_ADJACENT_NODE_ID). | Required. | Optional only in an exchange-state 00 (LEN) XID3, and not after a named XID3. A prenegotiation or negotiation-proceeding XID3 must carry it. `Activation.PeerName()` is empty for such a node. |

There is no separately defined adjacent CP for a local service. The
concentrator's authenticated source route plays that role. If the partner
does send a CP name, it must match the route's `NETID.CP`. If it sends none,
the route's name is used.

## BIND (LU 6.2)

| Field | What the architecture says | snusnu before | snusnu now |
| --- | --- | --- | --- |
| PLU and SLU names | "Back-level implementations may omit the network ID" (FMT 6.3.20). An unqualified name takes the network ID of the node that sent it (APPN 2.8.5.12). | Required network-qualified names that matched character for character. | `lu62.QualifiedName` qualifies a bare name with the partner's network ID before comparing. |
| User data X'04', the PLU's user identity | Optional; it may omit the network ID (FMT 8.2.5). | Required. | Optional. When present it must name the PLU. |
| User data X'03', session instance identifier, format X'00' | Retired, but a receiver must handle it. The SLU echoes it with X'F0' if the PLU's network-qualified name is greater than its own, otherwise with X'00' (FMT 8.2.4; LU62 3.5.11.2). | Refused. | Echoed as specified. Format X'01' is answered with X'02', as before. |
| Destination of a BIND that SVC routes | As above: a bare SLU name is in the sender's network. | Bare names were taken to be in SNUSNU. | A bare name is resolved in order: SVC's own LUs (`SVC`, `PING`, `PRINTER`, `TN5250`, other local services) in SNUSNU; then the sender's network; then the one LU of that name the sender may reach. A bare `SNUSNU` is refused. |
| User data X'03', other formats | Only X'00', X'01', X'02' and X'F0' are defined (FMT 8.2.4). | Refused. | Refused; the log names the format. |
| Extended BIND: X'60' (FQPCID) and the X'2C' vectors | Optional. A back-level node sends a non-extended BIND, and the SLU generates its own FQPCID (LU62 3.5.15). "Nodes sending unextended BINDs must receive unextended RSP(BIND)s" (APPN 3.11.3.1.2). | Required. | A non-extended BIND gets a non-extended RSP(BIND), with no X'60' and no vectors. |
| Names in RSP(BIND) | Normally left out. But "LUs in some LEN implementations cannot accept a RSP(BIND) with the PLU and SLU names removed" (APPN 3.11.3.1.2, footnote 4). | Always left out. | Left out of an extended response. A non-extended response echoes them. |
| Fixed part, bytes 0-26 | Each byte has a set of LU 6.2 values (FMT 6.3.20): bytes 4-5 X'B0' with only the LU 6.2 bits; byte 6 bit 1 (FM headers) on; byte 7 bits 0-1 00 or 10; bytes 8, 9, 12, 13 pacing (one- or two-stage, adaptive); bytes 10-11 RU sizes with bit 0 set; byte 14 LU type 6, byte 15 level 2; byte 24 sync level and parallel sessions, with CNOS required when parallel sessions are; byte 25 bit 1 limited resource, bit 2 NNS hint, bits 6-7 compression; byte 26 cryptography 0. | Compared byte for byte against the V4R4 SNASVCMG and user-session BINDs. | Checked field by field against those ranges (`validLU62Fixed`). The response negotiates pacing and RU sizes and clears what the services do not support. |

## CNOS (X'1210')

| Field | What the architecture says | snusnu before | snusnu now |
| --- | --- | --- | --- |
| Byte 7, drain flags | Reserved unless byte 6 (action) is X'02' close (FMT 13.3.2.1). | Any non-zero byte 6 or 7 refused unless every limit is 0. | A reserved bit is ignored. Only an action other than set (X'00') with non-zero limits is refused. A reply echoes bytes 6 and 7. |
| Byte 16, mode name length | 0 to 8; the name is omitted when it is 0 (FMT 13.3.2.1). | Accepted already. | Unchanged. The blank mode of a back-level node is a zero-length name. |

## Observed: a System/36 as PLU and SLU

These come from runs of SSP 7.5 APPC on SIM/36 against the QA concentrator.
SSP 7.5 is the operating system of the System/36.

- **XID3:**
  - block X'03E', with no CP name;
  - exchange state 00;
  - NRM, with ABM off;
  - maximum BTU 265, window 7.
- **SNASVCMG BIND from the System/36:**
  - non-extended;
  - unqualified names, blank-padded to 8;
  - X'03' with format X'00';
  - X'04' naming the PLU.
- **The System/36's RSP(BIND) as SLU:**
  - no names in the fixed part;
  - user-data subfield X'05', the SLU name;
  - X'03' echoed with format X'00'.

  The System/36 also accepts snusnu's form, which echoes the names and
  chooses X'F0' or X'00' by name order.
- **CNOS request:**
  - mode name length 0;
  - byte 7 = X'01' (target drain) in a set-limits request;
  - limits 8/4/0.

  The CNOS reply echoes the request with byte 4 X'0A'.
- **Two System/36s through the concentrator.** One System/36 is primary and
  the other secondary, each on its own router. They complete all of the
  following end to end, without the concentrator inspecting either side:
  - XID;
  - SNRM;
  - the SNASVCMG BIND;
  - CNOS;
  - the user-session BINDs in both directions.

  The SIM/36 gate `snusnu_s36_pair` runs this.

## Observed: a System/36 APPN subsystem

SSP 7.5's APPN subsystem sends a different XID3 and an extended BIND. The
full capture is in the syspass_research note
`docs/s36/comms/appn-vs-len-on-the-wire-2026-12-17.md`.

- **XID3:**
  - byte 9 = X'F4': network node, CP services, CP-CP sessions,
    negotiation-proceeding;
  - byte 10 = X'C0': adaptive BIND pacing;
  - CV X'0E' X'F4' carries the CP name, NETID.LOCATION;
  - CV X'0E' X'F7' carries the adjacent link station name (the remote
    system);
  - ABM is still 0 (NRM primary).

  The local services accept this XID and answer as a non-networking node
  (`TestAPPNNetworkNodeOnNRMLink`). The System/36 accepts that answer when
  its remote system is defined as a non-networking node (CNFIGICF display
  28.0, option 1).
- **SNASVCMG BIND:**
  - extended: byte 7 bit 6, CV X'60' FQPCID, X'2C' `#CONNECT`, and X'2B', a
    one-hop RSCV;
  - X'04' is network-qualified;
  - the PLU and SLU name fields are still unqualified.

  This BIND is accepted (`TestManagementResponseToAPPNBindWithUnqualifiedNames`).
  The response is extended: no names, X'05', and the FQPCID echoed.

**Not supported: the System/36 as an APPN network node peer.** Suppose the
System/36 defines its partner as a networking node (display 28.0, option 2).
It then requires the partner's XID3 to claim network node with CP-CP
sessions. Otherwise it answers with CV X'22' (byte 8, bit 9) and
disconnects. When the partner does claim network node, the System/36 sends
a CPSVCMG BIND with COS `#CONNECT` at once, to set up NN-to-NN CP-CP
sessions. That is valid APPN. But snusnu's local services are not a network
node and serve no CPSVCMG sessions, so they cannot be that partner.
A System/36 must define snusnu as a non-networking node. With that
definition it works as a LEN-attached network node: every remote LU must be
predefined under the remote system.

## Refusals name the field

When an LU 6.2 BIND is refused, the error now names what failed. Examples:

- "BIND byte 24 = X'22': parallel sessions without CNOS support";
- "PLU X is not the partner Y";
- "user data X'04' does not name the PLU".

Before, it said only "unsupported management BIND".

Byte-for-byte templates remain where a service really does depend on them:
the printer and RWS paths keep their replay templates (`bindfixed.go`).

## What is still refused

- A BIND that is not LU 6.2 (byte 14 not 6), or not FM profile 19 and TS
  profile 7.
- Cryptography (byte 26 not 0), or an unknown session instance identifier
  format.
- A fixed link station role against the same fixed role.
- A CP name in the XID that differs from the authenticated route.
- A prenegotiation or negotiation-proceeding XID3 with no CP name, or a
  nameless XID3 after a named one.
- An SNASVCMG BIND whose PLU is not the routed partner, or whose SLU is not
  the service.

## Test vectors

The tests use synthetic vectors, built field by field from the formats
above. They contain no bytes captured from IBM software:

- `sna/xid3/activation_test.go`: `lenNRMPrimary` is a LEN NRM primary XID3
  with no CP name and exchange state 00. `TestActivationLinkModeAndRoles`
  covers link mode echo and the role check.
- `sna/lu62/bindnegotiate_test.go` builds a non-extended SNASVCMG BIND with
  unqualified names and a format X'00' session instance identifier, and
  checks the response: names echoed, X'F0' or X'00' chosen by name order, no
  X'60'.
- `concentrator/internal/server/local_sna_service_test.go` activates the
  PING service with that XID3 and BIND.
- `sna/lu62/bindnegotiate_test.go` `appnManagementBind`: the extended form,
  with unqualified name fields, a qualified X'04', X'60', X'2C' and X'2B'.
- `sna/xid3/activation_test.go` `TestAPPNNetworkNodeOnNRMLink`.
- `sna/lu62/cnos_test.go` `TestCNOSSetLimitsEmptyModeNameAndReservedDrain`:
  a set-limits request with an empty mode name and the reserved
  target-drain bit set.

The IBM i replay tests still pass unchanged. The responses to V4R4 and V5R4
partners are the same bytes as before.

## An NRM partner reached across LLC

An S/36 on SDLC (ABM off) can reach an IBM i on LLC (ABM on) through
snusnu. Each side's XID then describes a link the other does not have. Each
link adapter therefore owns its own link's XID3 fields: sna_router sets
them for the LAN, and SIM/36 for the SDLC line, as DLSw does for
SDLC-to-LLC conversion. The rules are in `docs/websocket-protocol.md`,
"Link fields in a relayed XID3". Not yet run end to end.
