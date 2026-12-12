# SNUSNU.PRINTER interoperability lab

This page records the lab work that carried a spool file from IBM i through a
router to the concentrator's embedded printer, over both AnyNet and LLC, and
showed it as fixed-pitch text and a greenbar PDF. The service and its setup
are in [Printing from IBM i](printer.md).

**Acceptance was reached on 2026-11-30 over both LLC and AnyNet**: complete
V5R4 spool files reached the production concentrator service and were
stored, previewed and rendered as PDF. The sections below are in lab order.
The last ones describe the accepted exchange and the AnyNet run.

## Printer protocol

Sources:

- The IBM [5494 remote workstation controller setup](https://www.ibm.com/support/pages/configuring-5494-remote-control-units):
  IBM i needs an APPC controller and a separate remote workstation
  controller. Its LU 6.2 sessions use mode `QRMTWSC`: a
  controller-management session and printer sessions. A printer device can
  be `3812` model `1`, class `*RMT`, attached to the remote workstation
  controller. The host sends SCS in encapsulated LU 4 PIUs.
- [RFC 4777 section 11](https://www.rfc-editor.org/rfc/rfc4777.html#section-11)
  describes TN5250E printer records. It does not apply to this SNA path.
- [Microsoft's APPC printing documentation](https://learn.microsoft.com/en-us/host-integration-server/core/as-400-appc-printing1)
  describes SCS and optional Host Print Transform. The first target is SCS
  text; an HPT or IPDS stream needs a separate renderer.
- The [IBM 5494 Functions Reference, chapter 8](https://bitsavers.trailing-edge.com/pdf/ibm/5494/SC30-3533-02_5494_Remote_Control_Unit_Functions_Reference_Rel_2.0_199311.pdf)
  settles the session direction:
  1. The 5494 negotiates session limits with CNOS and initiates the
     controller BIND.
  2. It reports a powered-on printer.
  3. IBM i validates the device and initiates a second LU 6.2 BIND for that
     printer.
  4. LU 4 printer traffic is encapsulated inside the LU 6.2 device session.
- IBM's [LU 6.2 guide](https://www.ibm.com/docs/en/SSLTBW_3.1.0/pdf/istp620_v3r1.pdf)
  defines basic and mapped FMH-5 conversation forms. The parser accepts
  either. The Release 3.2 controller template uses the basic `D0` form; its
  complete runtime PIP and transmitted Attach still need a trace.

The firmware builds the power-on report as an NMVT FID2 PIU and submits it to
a resident session service. The final framing that service produces has not
been recovered. The service needs the controller conversation and the
power-on report before a writer can send spool data.

### Library state before the live exchange

`sna/services/printer`, the transport-independent Go package:

- Parses the IBM-defined inner LU 4 FID3 PIU header, classifies a printer
  BIND, builds candidate ACTLU and printer BIND responses, and renders
  common SCS fixed-pitch text.
- Parses and emits the observed private `D824` controller GDS around one
  complete inner PIU. It rejects mismatched lengths and keys.
- Advances its LU 4 device state through ACTLU and BIND only after the
  transport acknowledges each prepared response. The outer device-session
  envelope is outside that state machine.
- Encodes the short, hardware-only NMVT Reply Product Set ID that announces
  a powered-on printer. The caller supplies the runtime SNA address and VPD.
- Does not perform APPC session management, store jobs, or produce a PDF.

The candidate ACTLU response was exercised against the guest for station 56
and printer address 01. The address-01 response was delivered over LLC and
acknowledged at the outer SNA level, but the host did not send the following
LU 4 printer BIND. VG15 adds no LU 6.2 GDS envelope to the NMVT. The resident
session service's final wire framing and runtime FID2 TH/RH still require a
physical-controller capture.

The concentrator had owner-scoped durable raw SCS storage, a searchable print
list, a monospace preview and a greenbar PDF writer, not yet connected to a
live 5494 printer conversation. The renderer keeps no font, forms or
graphics orders, so raw SCS is stored with each preview.

`sna/lu62`:

- Builds candidate `QRMTWSC` CNOS and controller BIND requests with dynamic
  LU names, CP name and FQPCID.
- The 5494 CNOS helper requests one source-controlled controller session and
  up to 56 target-controlled device sessions, matching the firmware's count
  direction.
- The CNOS reply validator checks the accepted-pending service, mode,
  session limits and reversed FID2 addresses before the controller proceeds.
- Outbound CNOS uses the 15-byte FMH-5 Attach observed in the 5494 firmware.
  The parser also accepts the 12-byte form captured from V4R4.
- The binary architecture-TP Attach parser keeps controller TPN `30F0F6F6`
  without treating it as an EBCDIC application name.
- A live V5R4 guest accepted the CNOS and controller BIND requests over
  AnyNet.
- Offers a candidate controller Attach from the mutable work area and
  appends the 18-byte allocation/PIP record built by VG0F. The PIP is fixed
  except for one runtime controller-table byte, which the caller supplies.
  The firmware proves the TPN overwrite, PIP construction and append length.
  V5R4 positively acknowledged the QA probe's Attach.
- Sending the NMVT on the network-management path was not yet implemented.

## V5R4 guest setup and probe

The writable V5R4 B clone from the [EE APING lab](ee-aping-lab.md) got a
`5494` remote workstation controller `SNUPRT`, remote location `PRINTER` in
NETID `SNUSNU`, and a `3812-1` remote printer device `SNUPRT01` at address
`01`. The guest accepted these commands, varied the controller on and
submitted a writer for `SNUPRT01`:

```text
CRTCTLRWS CTLD(SNUPRT) TYPE(5494) MODEL(1) LINKTYPE(*NONE) RMTLOCNAME(PRINTER) RMTNETID(SNUSNU)
CRTDEVPRT DEVD(SNUPRT01) DEVCLS(*RMT) TYPE(3812) MODEL(1) LOCADR(01) CTL(SNUPRT) FONT(11)
ADDCFGLE TYPE(*APPNRMT) APPNRMTE((PRINTER SNUSNU SNAB SVC SNUSNU *NONE *NO))
VRYCFG CFGOBJ(SNUPRT) CFGTYPE(*CTL) STATUS(*ON)
STRPRTWTR DEV(SNUPRT01)
```

These forms summarize values entered through the V5R4 prompts. Confirm the
syntax with the prompts before replaying them on another release.

- `SNUPRT` and `SNUPRT01` stayed **VARY ON PENDING**.
- With the job output queue set to `SNUPRT01`, a `DSPLIB LIB(QGPL)
  OUTPUT(*PRINT)` spool was requested. No printer data reached the
  concentrator.
- `RMTLOCNAME(PRINTER)` was corrected on the isolated guest with
  `CHGCTLRWS CTLD(SNUPRT) RMTLOCNAME(SVC)`. IBM's
  [5494 configuration guide](https://www.ibm.com/support/pages/configuring-5494-remote-control-units)
  shows that the remote workstation controller's location is the 5494 CP
  name, matching the APPC controller's remote CP. The guest's `LLCPRT` and
  `ANYSVC` APPC controllers both name `SNUSNU.SVC`; `DSPCFGL CFGL(QAPPNRMT)`
  confirmed a `SVC` remote-location entry for the guest's local LU
  `SOLNET.S1054504`. A separate `SNUSNU.PRINTER` LU stays advertised for the
  user-facing printer service. The correction alone did not vary `SNUPRT01`
  on.

### Diagnostic PRINTER LU over EE

An isolated QA concentrator advertised `SNUSNU.PRINTER` as LU 6.2 with a
diagnostic handler. A V5R4 `VFYAPPCCNN` to that LU sent a successful HPR
RouteSetup, then hit two independent gates:

1. The router's HPR session adapter rejects the service-directed `SNASVCMG`
   BIND because its exception names only `SNUSNU.PING` (`ManagementBind`).
2. Widening that exception to `SNUSNU.PRINTER` in a disposable probe build
   produced a real WebSocket circuit to local route `3`. The Go endpoint
   then rejected the BIND because its standalone LU 6.2 responder also names
   only `SNUSNU.PING` (`unsupported user LU 6.2 BIND`).

What followed:

- The repository got a QA-only `-printer-probe` endpoint. It advertises
  `SNUSNU.PRINTER`, completes link XID, and logs incoming FID2/session
  records. Run the QA binary with `-printer-probe -sna-debug` to record full
  protocol bytes and internal circuit state to stderr.
- The production service did not yet advertise PRINTER or accept printer
  BIND.
- The temporary router changes lived only in `/tmp/snusnu-printer-probe`.
  That probe used EE to establish a known route baseline; it did **not** test
  the required AnyNet or LLC routes.
- The pending controller shows that advertising a passive LU does not make a
  5494-like printer available to the guest. The service must initiate the
  controller session and accept the host-initiated printer session,
  including `QRMTWSC` application records.

### Isolated clone on sol10

- `-printer-probe-dial NETID.LU` makes the QA binary open one outbound native
  DLC circuit when the guest LU is advertised.
- The isolated V5R4 clone on `sol10` uses CP `SOLNET.PRTGUEST`, default LU
  `SOLNET.S1054504` and IP address `10.99.6.2`. Its `ANYSVC` AnyNet
  controller targets `SNUSNU.SVC` through a router listener at
  `10.99.6.1:397`.
- A `VFYAPPCCNN` to `SNUSNU.PRINTER` emitted real SNASVCMG and user TCP62
  Connect requests. The router admitted both after separating the FQPCID CP
  name from the LU name. The user request opened a native DLC circuit to the
  QA printer probe.
- A separate QA outbound circuit reached XID3 with the same router. These
  are connection probes, not printer traffic.
- The QA probe completes native SNASVCMG BIND, CNOS, BIS and UNBIND with the
  router's responder. The router then completes a separate outbound AnyNet
  management exchange with the guest. The guest's positive BIND response
  used instance marker `25`, which the TCP62 validator now accepts.
- The next QA controller BIND reached the router and exposed its fixed
  default-mode profile restriction. The router now accepts the 5494
  controller BIND profile, and the guest acknowledged that BIND and the
  following Attach.
- NMVT and the address-01 LU4 data path still needed completion before a
  spool file could be accepted.

The original V5R4 B guest has an `ANYPRT` controller varied off, because its
active `EETOA` low-entry-node controller already targets `SNUSNU.SVC`
(CPD2628 reason 00002217). It was left untouched. An LLC null XID sent to
that guest got no response, so the isolated clone became the capture target
for both media.

## Lab history

### Recovered V5R4 lab, 2026-11-04

After the recovered guest's controller and writer were reset:

1. A solicited printer PSID inside the controller `D824` exchange made IBM i
   initiate a second, host-controlled `QRMTWSC` LU 6.2 BIND.
2. IBM i accepted the candidate device BIND response and sent an Attach to
   TP `30F0F6F3`.
3. A firmware-derived `D822/0000` reply advanced it to an encapsulated
   address-01 ACTLU.
4. The QA responder returned the IBM-defined available-printer RU
   `0D 01 01 00 84 00 00 00` on the host-initiated outer session (TH class
   `2C`). The verbose router trace confirms delivery to IBM i and its
   positive outer SNA acknowledgment.
5. `SNUPRT` became `ACTIVE` and `SNUPRT01` became `VARIED ON`.

The writer then took a three-page `QPDSPLIB` file from the `SNUPRT01` output
queue. Its first inquiry asked to load form type `*STD`; replying `G` moved
the writer to `WTR`. No inner address-01 LU 4 BIND or SCS data followed.
About a minute after the ACTLU exchange, IBM i sent `CPA3387` (device not
available) to the writer.

Trials that followed, all QA probe observations over LLC. None delivered a
print:

- **New solicited/unsolicited PSID pair, an unsolicited power-on PSID after
  ACTLU, and the NMVT solicited flag set:** each was acknowledged; none
  produced the LU 4 BIND.
- **SS-LU `LUSTAT 00010000` after ACTLU:** IBM i ended the device session
  with `UNBIND FE`, sense `20020000`. The diagnostic was removed. The gate at
  this point was the device-session behavior after ACTLU, or a guest-side
  reason for withholding the LU 4 BIND.
- **Powered-down ACTLU response, then `LUSTAT` (clean IPL):** the firmware
  fallback response `0D 01 01 00 84 20 00 00`, then, after IBM i
  acknowledged it, SS-LU `LUSTAT 00010000` on normal flow with change
  direction in the inner RH (`3C 41 4B 80 20`). One trial sent it
  immediately, another after five seconds. The router confirms delivery of
  both. Neither caused an immediate `UNBIND FE`, and IBM i showed
  `SNUPRT01 VARIED ON`. The writer still claimed the queued three-page file,
  then raised `CPA3387` without a LU 4 BIND or SCS. Both variants were
  removed from the Go worktree. Logs: `qa-off-ready-clean.log`,
  `router-off-ready-clean.log`, `qa-off-ready-delay-clean.log`,
  `router-off-ready-delay-clean.log`.
- **Outer ACTLU reply RH `03 90 20` instead of `03 91 20` (clean IPL):** the
  inner response stayed `3D 41 EB 80 00 0D 01 01 00 84 00 00 00`. The router
  logged the reply arriving over WebSocket, sent on LLC2, and the guest's LLC
  RR. IBM i showed the printer `ACTIVE/WRITER` and took a queued `QPDSPLIB`
  file, but sent no LU4 BIND or SCS. About three minutes later it sent SIGNAL
  `C9 00 01 00 01` and raised `CPA3387`. Clearing the outer pacing indicator
  did not establish readiness. Removed. Traces: `qa-actlu-no-pi.log`,
  `router-actlu-no-pi.log`.
- **Independent SSCP-PU Reply PSID after the address-01 ACTLU** (TH
  `2C 00 00 01`, 5494-derived NMVT body): V5R4 acknowledged the ACTLU
  envelope, then rejected the PSID with sense `10030001` against
  `41 03 8D`. The router confirmed both records reached the guest. Traces:
  `qa-direct-psid.log`, `router-direct-psid.log`.
- **PSID deferred until the ACTLU envelope's positive acknowledgment:** could
  not be run. Later controller startups sent a different first application
  record, `D822 89 08 F8 00 ...` followed by `07 07 08 64 00 00 00`, instead
  of the earlier `D822 00 00 EC ...`. The VG0F handler at image
  `0x1D2A..0x1D80` requires the word at D822 offset `+4` to be zero for its
  success path; a nonzero word is copied into its error state and posted to
  VG10 as event B1. That is a firmware branch, not a decoded IBM i reason for
  `89 08`. Logs: `qa-direct-psid-ack.log`, `qa-cold-direct-psid-ack.log`,
  `qa-noqnx.log`.
  - A clean IPL with QA and the router disconnected until sign-on did not
    restore the zero-status form.
  - The guest's auto-created `QNXDEV` 3287 device at address 01 was varied
    off and removed for a conflict test. That run reached XID/link
    activation but not the controller application record.
  - The next isolated IPL, again with QA and the router disconnected until
    sign-on, completed XID3 and the router reported link ready, but no ACTLU
    followed. `WRKCFGSTS` showed `LLCPRT` and its `SVC` device as `VARY ON
    PENDING`. `STRMOD SVC SVC MODE(QRMTWSC) RMTNETID(SNUSNU)` completed but
    produced only the source session's UNBIND. The history log recorded that
    LLCPRT contacted the Ethernet line and SVC varied on, with no later SNA
    failure reason. Logs: `qa-noqnx.log`, `router-noqnx.log`. Removing the
    auto-created device did not restore printer startup.
- **`STRMOD` retry with `PASSIVE_THEN_SOURCE`:** IBM i initiated the
  management CNOS. QA accepted CNOS and BIS, then, with the QA-only
  `PASSIVE_THEN_SOURCE` option, initiated the 5494 source CNOS itself. This
  reached the controller BIND and Attach, the solicited printer PSID, the
  host's parallel device BIND and Attach, and the address-01 ACTLU. Both
  verbose logs show the ACTLU response returning to IBM i, and the guest
  sent a positive outer response. Logs: `qa-passive-then-source.log`,
  `router-passive-then-source.log`.
  - The ACK-timed independent PSID in that run was rejected with sense
    `80050000`: its FID2 destination/source address pair did not name an
    active session.
  - A clean retry without that PSID reached the same ACTLU response, with a
    positive outer acknowledgment, and no LU4 printer BIND. The `SNUPRT01`
    writer selected a three-page `QPDSPLIB` spool but stayed in
    `QDMCOPEN`/`QWPOPEN`/`QT3REQIO`. After about two minutes IBM i sent a
    SIGNAL and posted `CPA3387`: `SNUPRT01` was unavailable because it was
    not powered on, varied on, or was in use. `WRKCFGSTS` showed it varied
    on, so the printer-ready state was still missing. Logs:
    `qa-actlu-clean-retry.log`, `router-actlu-clean-retry.log`. Neither run
    received SCS data.
- **Independent printer NMVT right after IBM i answered the
  controller-conversation power-on report:** IBM i answered it positively,
  initiated the parallel 5494 device session, and separately sent a direct
  FID2 ACTLU with `DAF=01/OAF=00`. That ACTLU appears to belong to the
  auto-created `QNXDEV` under APPC controller `LLCPRT`; QA had ignored it
  before. A new opt-in QA response returned the documented available-printer
  ACTLU RU on the reversed FID2 addresses, and the encapsulated address-01
  ACTLU on the 5494 device session was answered too. `QNXDEV` stayed `VARY ON
  PENDING` and no LU4 BIND followed. Logs: `qa-combined-psid.log`,
  `router-combined-psid.log`, `qa-direct-actlu.log`,
  `router-direct-actlu.log`.
- **`LLCPRT` changed to `AUTOCRTDEV(*NONE)`, `QNXDEV` removed:** activation
  still completed source CNOS, controller BIND/Attach, both PSID
  acknowledgments, the host's device BIND/Attach and the encapsulated
  address-01 ACTLU. The available-printer response was delivered and
  positively acknowledged. No direct FID2 ACTLU or `QNXDEV` appeared.
  `WRKCFGSTS` showed `SNUPRT01` Active, but the writer received `CPA3387` at
  23:53:29, with no LU4 BIND or SCS. Logs: `qa-direct-actlu.log`,
  `router-direct-actlu.log`, circuit `1fdf212d-5680-409d-b81f-2439f4c8d7c5`.
- **Outer response to the encapsulated ACTLU `03 80 20` instead of
  `03 91 20`** (definite response, no pacing flag): the router delivered it,
  but IBM i sent no outer response, LU4 BIND or SCS. After about two minutes
  it sent SIGNAL `C9 00 01 00 01` and posted `CPA3387`. The Go change was
  removed. Logs: `qa-definite-device.log`, `router-definite-device.log`,
  circuit `6fcb47ea-4e01-4d8d-aaa5-7b4faeb04b59`.
- **Independent Reply-PSID with FID2 `2C 00 00 00` instead of
  `2E 00 00 00`:** the firmware's NMVT sender starts with class `2C` before
  the resident session service patches runtime addressing. IBM i answered
  positively and went through the same device BIND, Attach and encapsulated
  address-01 ACTLU. The writer again posted `CPA3387` with no LU4 BIND or
  SCS. The synthetic zero addressing and VPD mean neither FID2 form can be
  taken as the real 5494 wire form. The QA flag was removed. Logs:
  `qa-host-assigned.log`, `router-host-assigned.log`, circuit
  `9f8a5c66-e63f-432e-8597-5dd5acc0e5d6`.
- **Warm controller reactivation:** IBM i sent the second startup form,
  `D822` data beginning `89 08 F8` followed by `07 07 08 64 00 00 00`. The
  probe does not decode it and activation stopped there. A clean IPL and an
  explicit controller vary-off/on returned the longer `D822` form. The short
  form needs separate firmware/host analysis and must not be treated as an
  address-01 printer record.

#### Fresh clone after the host power loss

A fresh writable V5R4 clone was booted and signed in with the lab image's
existing QA account. The source image was left untouched. The clone uses
`SOLNET.PRTGUEST`, `SNUSNU.SVC`, 5494 remote controller `SNUPRT`, and
`3812-1` printer `SNUPRT01` at location `01`.

- The verbose LLC router and QA concentrator completed XID3, source
  `QRMTWSC` CNOS, the 5494 controller BIND and the `30F0F6F6` Attach. The
  guest then sent its address-56 LU7 setup traffic. A three-page `QPDSPLIB`
  spool was queued on `SNUPRT01`, which stayed `VARY ON PENDING`; no
  address-01 LU4 BIND or SCS arrived.
- `STRMOD` without the remote network identifier reported a route-selection
  error. `STRMOD SVC SVC MODE(QRMTWSC) RMTNETID(SNUSNU)` completed and
  immediately led to the source controller exchange.
- A Reply-PSID with FID2 OAF `01` got negative sense `10030001`. The original
  zero-address form got a positive SNA response, so the OAF trial was
  removed.
- The host auto-created `QNXDEV` at `16:06:09`, the same second as the
  Reply-PSID acknowledgement and a direct FID2 ACTLU. `QNXDEV` is a `3287`
  remote printer at local address `01` under APPC controller `LLCPRT`. The
  trace does not show whether the NMVT or the ACTLU response caused its
  creation; its relationship to the pending 5494 printer is unproven. The
  guest also reported `QNXDEV` not responding normally, with ACTLU response
  code `00000000`.

Address-56 LU7 follow-up, derived from firmware, run on LLC with router and
QA debug traces:

- `VG0F` emits a controller `D823/02` notice after the first fragment of the
  host's 792-byte address-56 structured field. `VG03` copies the eight-byte
  `00 00 88 00 05 D8 22 10` template after the complete three-fragment
  chain.
- With these two replies, V5R4 sent a further short `D822/02` structured
  field. The same `D822/10` response advanced it to an inner address-56 LU7
  `UNBIND`. QA answered the `UNBIND`, and V5R4 positively acknowledged each
  new outbound record.
- `SNUPRT01` stayed `VARY ON PENDING` and no address-01 LU4 BIND or SCS
  followed. This closed the address-56 exchange without establishing
  printer readiness.
- A Reply-PSID placed directly on the controller-session FID2 address pair
  `(1,2)` with TH byte `2E` drew an immediate `UNBIND FE`, sense `20020000`
  (chain error). Removed. The zero-address NMVT stayed the only form the
  guest had acknowledged, and that acknowledgement did not activate the
  printer.

Host Request PSID (`8090`):

- The next LLC trace completed the address-56 LU7 exchange, including its
  final DACTLU, and sent a zero-address unsolicited Reply-PSID. IBM i
  acknowledged it, then requested Product Set ID with `8090` inside a
  controller `D824` record on SS-PU address `00`. The request held subvectors
  `02 83` (node and attached devices) and `03 85 01` (unsolicited criteria),
  procedure ID `0001`. QA answered that inner request positively.
- A Reply-PSID sent inside `D824` caused `UNBIND FE`, sense `20020000`. Sent
  as a separate FID2 management PIU, it got a positive SNA response.
- VG15's request handler builds the controller PSID before walking attached
  devices. QA followed that order: a firmware-shaped controller record with
  `5494` identity and procedure ID `0001`, then an address-01 `3812` record.
  Both separate FID2 PIUs got positive responses over LLC. The controller and
  printer VPD values are synthetic lab values; the controller's runtime
  identity and the printer's twinax VPD have not been captured. `SNUPRT01`
  stayed `VARY ON PENDING` with no address-01 BIND or SCS. Positive SNA
  responses show syntactic acceptance by the host communications stack, not
  activation by the remote-workstation-controller application.
- A control run without the unsolicited power-on report still got the same
  `8090` request after the address-56 LU7 exchange. The request is a
  controller-setup step, not proof that the earlier power-on report reached
  the printer application.
- Another run sent the unsolicited report after both solicited replies, with
  FID2 sequence numbers `0001`, `0002` and `0003` for the node reply, device
  reply and power-on report. IBM i acknowledged all three. `SNUPRT01` stayed
  pending and its writer reported the device not powered on or varied on.
  The open question became how the host correlates the accepted NMVT with
  the remote 5494 controller and address-01 device.
- The firmware's controller Reply-PSID builder copies fixed `03 20` bytes
  into its node status subfield. The QA record was corrected and again got a
  positive SNA response, without activating `SNUPRT01`.
- A controller-session `D824` power-on trial failed with `UNBIND FE`, sense
  `20020000` (chaining sequence error), even with the 5494-originated
  transmit sequence `0002`. The
  [5494 Functions Reference](https://ardent-tool.com/5494/SC30-3533-04_5494_Remote_Control_Unit_Functions_Ref_Rel_3_1_1995.pdf)
  describes workstation notification and SSCP-PU management traffic as
  carried on the LU 6.2 controller session. Positive replies to standalone
  NMVTs therefore do not show that the closed controller application saw a
  power-on event. The controller-session envelope stayed the acceptance gate.

### Live V5R4 native LLC probe, 2026-11-03

The isolated V5R4 guest at MAC `02:04:ac:05:45:04` connected over 802.3 LLC2
through the Rust router on `sol10` to the QA concentrator. It identified
itself as `SOLNET.PRTGUEST` with LU `SOLNET.S1054504`. The QA responder
completed the guest-originated SNASVCMG BIND, default-mode CNOS, BIS and
UNBIND on this native circuit. This verifies the native transport and
management path; it carried no printer job.

Session activation:

- Right after BIS and before the management UNBIND, the guest sent a second
  BIND: FID2 addresses `(2,2)`, PLU `SOLNET.S1054504`, SLU `SNUSNU.PRINTER`,
  blank mode. This was the separate user connection requested by
  `VFYAPPCCNN`, not a `QRMTWSC` controller BIND. The probe did not answer it;
  it is not evidence that the controller session advanced.
- A concentrator-originated source-management BIND was rejected before
  QRMTWSC CNOS. Address pairs `(2,1)` and `(2,3)` returned `80040000`
  (unknown or missing SLU name). `(2,2)` returned `08090000` (mode
  inconsistency), including with PLU `SNUSNU.PRINTER` and SLU
  `SOLNET.S1054504`. The equal address pair is a valid wire shape: the guest
  itself sent a BIND on `(2,2)`. The next native gate was the correct
  source-session activation.

Direct NMVT:

- A QA-only short hardware PSID with FID2 addresses `00/00`, RH `0B 80 00`
  and address-01 status `09 82 04 10 00 01 03 20 01` got a positive IBM i
  response:

  ```text
  2C FF 00 00 00 01  8B 80 00  41 03 8D
  ```

- IBM i then sent `2F 00 01 00 00 00 6B 80 00 0D 01 01`, a direct FID2
  ACTLU. Its FID2 address byte `01` names the outer LU session, not twinax
  printer address 01. A 5494 workstation address appears in the inner FID3
  LSID (`41` for the address-01 SS-LU session), which this PIU lacks. QA
  returned `0D 01 01 00 84 00 00 00`, but that is not printer activation.
  This is a real guest response to a constructed record, not a captured
  physical 5494.
- The `3812` VPD fields and address-list prefix were chosen for the lab and
  are unverified against hardware. `SNUPRT` and `SNUPRT01` still reported
  `VARY ON PENDING`; no inner FID3 address-01 ACTLU, LU4 BIND or SCS
  followed.
- The guest rejected a shared-session QRMTWSC Attach with `80050000` after
  its default management session ended. The source CNOS/session association
  was the next blocker.
- After `SNUPRT` was corrected to `RMTLOCNAME(SVC)`, QA also advertised a
  controller LU `SNUSNU.SVC` next to `SNUSNU.PRINTER`. The guest's LLC
  management BIND then named `SNUSNU.SVC`, its CNOS completed, and IBM i
  acknowledged the address-01 NMVT. `SNUPRT` stayed pending: the source
  controller BIND was still missing on LLC.

Source-session probes, each removed after capture and run with QA and router
debug logging:

- **QRMTWSC Attach right after the guest's SNASVCMG BIND, or on receipt of
  its BIS before answering BIS:** host UNBIND type `FE`, sense `20030000`
  (bracket state error).
- **Attach after BIS completion:** `80050000`, because the session had
  ended. These rule out reusing the guest's default-management bracket in
  those states; they do not identify the source-session activation sequence.
- **Outbound source BIND with the captured `6B 80 00` request RH**, sent
  right after XID and then only after answering the host's `ACTLU`, on
  `(2,1)`: `80040000` in both orders. Using the advertised `SNUSNU.PRINTER`
  and `SOLNET.S1054504` LU names after `ACTLU`: also `80040000`.
- **Source BIND on `(2,2)` while the guest-originated management session was
  still active, just after the default-mode CNOS reply:** `08090000`.

The rejection persists across the request RH, those names and those three
timing points. The 5494 BIND builder at VG10 image `0x6185` copies a TH
template with zero DAF/OAF bytes and a sequence from the runtime session
record at `+0x2e`; the common send routine fills addressing from the resolved
session descriptor. The firmware does not supply a constant DAF/OAF pair for
a native source BIND. Re-varying `SNUPRT` with the LLC route online produced
no controller PIU; a later `VFYAPPCCNN` sent only a blank-mode user BIND.
This fits management state surviving the QA restart, so further trials need
controlled fresh guest/session state and the descriptor mapping, or a real
5494 trace.

### Live V5R4 AnyNet controller trace, 2026-11-03

The isolated V5R4 clone at `10.99.6.2` accepted `QRMTWSC` source CNOS (57
sessions, one source winner, 56 target winners), the 5494 controller BIND,
and the `30F0F6F6` controller Attach with the firmware-derived PIP. The first
`08640000` FMH-7 termination came from an earlier failed `SNUPRT` controller
state: guest message `CPF9360` said later connection attempts were rejected
because the controller was not valid. Varying `SNUPRT` off and on cleared it.

With the controller active, the host sent a private `D822` record, then a
`D824` GDS carrying an inner FID3 ACTLU:

```text
00 0C D8 24 3D 78 6B 80 00 0D 01 01
```

The `D822` is a controller clock update. In `VG0F.BIN`, image `0x1D2A`
recognizes GDS key `D822` with subtype zero and calls `0x1F37`, which reads
six EBCDIC digits at record offsets `0x46` and `0x4C` and invokes BIOS clock
interrupts `1A/05` and `1A/03`. In this run the fields decode to `261103` and
`153227`, matching the guest date and time. It carries no printer address.

QA answered the ACTLU and the guest moved to an inner LU 7 BIND at FID3
address `38` (LSID `F8`):

```text
00 23 D8 24 3D F8 6B 80 00 31 00 07 07 B0 B0 10 81 ...
```

The probe echoed this BIND as a positive inner response. The guest then sent
`00 10 D8 24 3C F8 03 90 20 04 F3 00 05 D8 20 02`. A rerun with verbose
router and QA logging matched the QA ACTLU response to the router's WebSocket
receive event and to the complete TCP62 normal record accepted by the socket:

```text
QA PIU:     2e00010200020391200011d8243d78eb80000d01010084000000
TCP62:      0000001b0000020390200011d8243d78eb80000d01010084000000
```

The following LU 7 BIND confirms the guest processed that response. With
`transport_ip_sna=debug`, the router logs each complete TCP62 record at the
socket boundary. These are observed guest bytes; the probe responses are
constructed. Station `38` is not the printer at address `01`, and its LU type
is 7, not 4. The controller stayed `VARY ON PENDING`, with queued spool files
but no address-01 printer BIND or SCS.

Further AnyNet findings:

- **Unsolicited positive inner response to the next address-56 LU7 FMD
  (`03 90 20`):** the guest sent a TCP62 expedited SIGNAL `C9 00 01 00 01`
  and a negative inner response, sense `10030000`. `03 90 20` is
  exception-response form, so the trial was removed. It exposed a router
  gap: the AnyNet converter rejected all TCP62 expedited records and closed
  the circuit. The converter now restores the FID2 expedited bit, forwards
  the SIGNAL to the concentrator and sends the five-byte TCP62 ACK. Router
  and QA traces confirm the SIGNAL arrived at QA.
- **NMVT on the controller association:** with `SNUPRT` on remote location
  `SVC`, an outbound circuit from LU route `SNUSNU.SVC` again completed
  source CNOS, controller BIND and `30F0F6F6` Attach, and the guest emitted
  the address-56 LU7 exchange. Sending the direct address-01 NMVT PIU on that
  bound TCP62 controller association made the router reject it as `native
  PIU session address mismatch`; the guest never got it. AnyNet needs a
  separate management-services path for the NMVT, or evidence of the correct
  MPTN envelope.
- The AnyNet reverse gateway completes and releases its SNASVCMG management
  association before the controller session, so it could not carry the
  NMVT. A lab-only attempt to send the PSID as a TCP62 normal record on that
  association after CNOS/BIS got no IBM i response and did not change the
  controller exchange; it was removed from the router source. The native LLC
  path is verified for XID3, SNASVCMG and the direct NMVT (see above). The
  gate stayed the 5494 controller session and the host's printer-session
  BIND and private `D824` records.
- **LU7 query replies (`SNUSNU_PRINTER_PROBE_LU7_QUERY=1`):** the guest sent
  WSF `D8 20 02` inside the address-56 LU7 `D824` device GDS. QA returned the
  26-byte `VG03.BIN` Query reply template (file offset `0x183A0`). Bytes
  20–21 are normally patched from the controller's runtime capabilities; the
  probe used the disk defaults. The guest sent `D8 21 10`; QA returned
  `VG03`'s eight-byte reply template (file offset `0x183C2`); the guest sent
  another LU7 WSF starting `04 F3 03 18 D8 22 02`, whose meaning and chain
  were not yet known. The reply logic stays experimental and off without the
  environment flag.
- **Expedited response relay verified:** the guest's TCP62 expedited SIGNAL
  `C9 00 01 00 01` reached QA as FID2 PIU `2F00020180004B8000C900010001`. QA
  returned `2F0001028000CB8000`. The router logged that PIU, wrote TCP62
  record `0000000A018000CB8000` to the guest socket, and received the
  five-byte expedited ACK `0000000503`. The ACK proves only TCP62 delivery.
  No address-01 LU4 BIND or SCS followed.
- **Guest status:** `ANYSVC` and its APPC device `SVC00` active, `QRMTWSC`
  `ACTIVE/TARGET`. `DSPMODD QRMTWSC` showed the IBM-recommended 57
  sessions, 57 conversations and 56 locally controlled sessions. `SNUPRT`
  and `SNUPRT01` stayed `VARY ON PENDING`. Mode capacity and the controller
  association were present; the address-01 device announcement and LU4
  session were the gate. IBM's
  [5494 configuration instructions](https://www.ibm.com/support/pages/configuring-5494-remote-control-units)
  distinguish the APPC and remote workstation controller descriptions and
  specify those QRMTWSC limits.
- **Simultaneous media:** with the AnyNet circuit open, a second QA listener
  and LLC router on `sol10` published the managed MAC, but `LLCPRT` was
  varied off and `VRYCFG` returned `Controller LLCPRT Vary Configuration
  failed`. No LLC XID or NMVT followed. The second pair was stopped, leaving
  the AnyNet circuit untouched. No evidence either way on simultaneous paths
  to `SNUSNU.SVC`.

Back on native LLC, with `LLCPRT` active:

- A guest-initiated `VFYAPPCCNN` negotiated `QRMTWSC` with 57 sessions, 56
  source winners and one target winner. The guest accepted the direct
  address-01 NMVT Reply PSID. After the management UNBIND, QA sent a
  5494-style controller BIND on `(2,2)`. The identical 108-byte BIND left QA,
  reached the router over WebSocket and left `sol10` as an LLC I-frame. The
  guest acknowledged the frame and returned sense `08090000` (mode
  inconsistency); the router forwarded the 14-byte response to QA. Both relay
  directions work, but guest-initiated CNOS does not give a usable 5494
  source-winner controller session on that pair. Changing the address pair
  alone has no supporting evidence.
- **Source CNOS (`SNUSNU_PRINTER_PROBE_SOURCE_QRMTWSC=1`):** QA prepared a
  5494 source CNOS (`QRMTWSC`, 57 sessions, one source winner, 56 target
  winners) and used the guest's management LU `SOLNET.S1054504` in the source
  SNASVCMG BIND. The guest answered that BIND on `(2,1)` with `80040000`
  before any CNOS. The earlier source BIND with CP name `SOLNET.PRTGUEST`
  got the same sense. Both followed XID3/link readiness after varying
  `LLCPRT` on, with the guest's ACTLU following the rejected BIND. The
  successful AnyNet source CNOS uses a separate router-to-guest management
  path.
- `LLCPRT` has two LLC APPC devices: `PRINTER00` (`SNUSNU.PRINTER`) and `SVC`
  (`SNUSNU.SVC`). The first mode-status check looked at `PRINTER00` and
  showed only `SNASVCMG`. With `SVC` varied on, `STRMOD` for remote location
  `SVC`, network `SNUSNU`, device `SVC`, mode `QRMTWSC` completed.
  `DSPMODSTS` showed `SVC` ACTIVE, `QRMTWSC` Started, limits 57 total, 56
  local, one remote. The QA trace has the matching management BIND and CNOS.
  `SNUSNU_PRINTER_PROBE_PASSIVE_QRMTWSC=1` accepts that CNOS without
  injecting a controller BIND.
- Repeating the post-UNBIND `(2,2)` controller BIND in this state changed the
  sense to `80040000` (unknown or missing SLU name under IBM's Type 2.1 ASM
  rules). That does not show the FID2 destination address was wrong. The
  5494 source SNASVCMG/CNOS session must be activated separately; a
  target-side CNOS does not allocate its FID2 address. Still no LU4 BIND or
  SCS.
- The [IBM Type 2.1 format and protocol reference](https://bitsavers.org/pdf/ibm/sna/SC30-3422-0_SNA_Format_and_Protocol_Reference_Manual_-_Architecture_Logic_for_Type_2.1_Nodes_198612.pdf)
  gives first 5494 source-assigned LFSID `0200`, so the BIND-direction TH
  uses DAF `00` and OAF `02`. QA still got `80040000`. VG10 image
  `0x64B3..0x64C2` copies 28 template bytes, then overwrites the last with the
  PLU name length at RU offset 27, so the original 27-byte variable boundary
  was correct. A trial that inserted a 28th fixed byte got `08350027`
  (invalid BIND parameter at offset `0x27`) and was reverted. The QA source
  BIND then used the observed 5494 `D0 B3` fixed profile and shorter
  firmware-shaped user data. The router trace confirms the trial PIU and
  response crossed both ways.

**Secondary XID3 role, 2026-11-03.** Making QA's XID3 role secondary resolved
the source management BIND rejection. Over LLC, V5R4:

1. Positively answered the firmware-shaped source BIND.
2. Accepted source CNOS for QRMTWSC (57 total, one source winner, 56 target
   winners) and completed the UNBIND handshake.
3. Accepted the controller BIND and QND5MAIN Attach with TPN `30F0F6F6` and
   PIP subvector `04 D4 07 30`.
4. Sent its controller clock `D822` and a `D824` ACTLU and BIND for address
   56, LU7. QA answered both; the guest followed with a LU7 query.

The address-01 NMVT Reply PSID was acknowledged before and after the Attach,
but `SNUPRT` and its 3812-1 device `SNUPRT01` stayed VARY ON PENDING, with
no address-01 LU4 BIND or SCS. Next step: complete the address-56 LU7 query
and SIGNAL exchanges, then check whether IBM i activates the printer. Logs:
`/tmp/snusnu-printer-qa-secondary-3.log` and
`/tmp/snusnu-printer-qa-secondary-4.log`, with matching router debug logs.

AnyNet transport notes:

- The [TCP62 transport draft](https://datatracker.ietf.org/doc/html/draft-ietf-tn3270e-tcp62-00.txt)
  specifies LU 6.2 application conversion. IBM's
  [management-services guide](https://public.dhe.ibm.com/software/network/commserver/publications/cslin_64/czx41100.pdf)
  puts NMVT on the PU–SSCP management session. The router's TCP62
  controller association is an LU 6.2 session whose decoder reconstructs
  that association's FID2 addresses; reusing it for the NMVT would lose the
  management-session addressing. AnyNet acceptance needs an identified
  management transport or a captured OEM controller exchange. This is a
  transport finding, not proof that IBM i cannot support an AnyNet printer.
- An independent vendor's [I-O print-server guide](https://products.iocorp.com/ftp/Host_Print/Manuals/Print%20Servers%20User%27s%20Guide.pdf)
  documents an AnyNet printer configuration that creates a 5494 remote
  controller and printer device on IBM i, so shipped equipment had an AnyNet
  path. It does not publish the network-management wire format or a trace.
  Its firmware download refers to the former `ftp.iocorp.com` archive, which
  was not reachable.

#### 5494 Release 3.2 firmware

The archived [5494 Release 3.2 base diskette files](https://www.ardent-tool.com/5494/Files.html)
contain the controller sender code. In `5494_Base.zip`, `VG*.BIN` is 16-bit
x86 code.

- `VG1C.BIN` is the only module with the EBCDIC `QRMTWSC` constant
  (`D8 D9 D4 E3 E6 E2 C3` at file offset `0x2032`), near its
  `5494CONFDEFHOST` configuration strings.
- `VG10.BIN` has EBCDIC `SNASVCMG` at offset `0x7236`, and the fixed
  controller BIND prefix
  `6B 80 00 31 00 13 07 B0 B0 D0 B3 00 00 86 86 80 00 06 02` at `0x7244`.
  This supports the fixed portion built by the Go candidate; it does not
  show the dynamic names or PCID.
- At `VG10.BIN` offset `0x928A`, a basic-conversation FMH-5 work area has
  binary TPN `30F0F5F1` and the PIP-present flag set. At runtime the firmware
  copies `30F0F6F6` from `5494CONF.DAT` over that TPN for the controller
  Attach.
- VG0F builds the 18-byte allocation/PIP area as
  `00 12 12 F5 00 0E 12 E2 03 20 01 xx 38 04 04 D4 07 30`. `VG0F` reads `xx`
  from offset `+8` of shared far pointer `1000:C000` (image `0x1BDB`). `VG1C`
  sets that `+8` to zero at image `0x1751`, so zero is the initial value. A
  later runtime writer could change it; the transmitted work area needs
  capture.
- Another local constant holds `30F0F6F3`; the later device-session trial
  and VG10 parser trace identify it as an inbound device Attach TP.
- `DUMP5494.DAT` begins with `CC` filler and is not a useful trace.

None of this establishes a successful 5494 conversation.

`VG15.BIN` builds an NMVT Reply PSID (`41 03 8D` request, `00 90` major-vector
key) with address-01 power-on bytes `09 82 04 10 00 01 03 20 01`:

- Its product subvector starts `19 10` and copies machine type, model, plant
  and serial from runtime twinax VPD. The configured `3812` would be
  `F3 F8 F1 F2` in EBCDIC, but that value was not seen in a populated
  firmware VPD table.
- The [research report](https://github.com/friedkiwi/syspass_research/blob/master/docs/sources/ibm-5494-lu62-lu4-printer-wire-protocol.md)
  traces `VG15` building the NMVT and handing it to resident service `0x13`.
  VG15 adds no private LU 6.2 GDS. It prepends a 12-byte FID2 TH/RH/NMVT
  header; the resident service's final wire framing has not been recovered.
- RH0 is `0B`; RH1/RH2 and FID2 addressing come from runtime session state.
  VG15 marks the device ready after a resident-service transmit completion.
  The real runtime header bytes and any host application response beyond the
  SNA response need a live trace.
- IBM's 5494 Functions Reference says workstation notification reaches the
  host on the controller session, so a positive SNA response to a direct
  NMVT does not prove the controller application saw the announcement.
- IBM SNA Formats defines the `0A 04 01 00 00 00 00 00 00 01` Address List
  as one single local address: format `00`, five reserved zero bytes, then
  address `01`. The six zero bytes in QA's record are architected, not a
  missing MAC or CP identifier.

#### Controller-session trials on LLC, 3 November

- **Reply PSID after the controller Attach**, with the firmware-derived 5494
  controller XID: the same 75-byte PIU appears as QA WebSocket output, router
  WebSocket input and an LLC information frame to IBM i. IBM i returned
  `8B 80 00 41 03 8D`, relayed back to QA. A positive SNA response, not proof
  that IBM i accepted the VPD or tied `SNUPRT01` to the controller. Both
  stayed `VARY ON PENDING`.
- IBM i then completed an address-56 LU7 ACTLU and BIND, then `D820/02`
  query and `D821/10` station-state exchanges; QA's replies got positive
  responses. IBM i next sent an inner LU7 `D822/02` record, which the probe
  could not handle, and later an expedited SIGNAL. No address-01 LU4 BIND or
  SCS. `VG03.BIN` handles `D822`, so the exchange had to be derived from
  firmware.
- **`00 05 D8 23 02` on the controller session after the NMVT response:**
  UNBIND, sense `20020000` (chain error). Removed. `VG0F.BIN` runtime
  `0x1537` builds that GDS only for a station record whose state byte at
  `+3` is `01`; the `0x044F` event path invokes it when station state
  reaches `07`. It cannot be sent opportunistically.
- **`D823/02` after the first station-56 `D822/02` fragment:** IBM i
  acknowledged it and sent two more `D824` fragments. The three inner RUs
  were 50, 503 and 241 bytes: `04 F3` (Write Structured Field) then exactly
  `0x0318` (792) structured-field bytes. Inner RH chain flags: first `02`,
  middle `00`, last `01`; the last carried CD. A `D824` record is one PIU,
  not necessarily one complete application request. A second `D823/02`
  after the final fragment also got a positive response; no address-01 LU4
  session followed.
- VG0F's `D823/02` builder at image `0x1537` (file `0x1953`) checks the
  station state byte `+3` for `01`; only that branch allocates the five-byte
  `00 05 D8 23 02` record (instructions `0x15C2..0x15D2`). Its `D824` receive
  path at image `0x2AF9` checks GDS length and subtype before dispatch. The
  trial did not show station 56 was in that state, so the positive
  acknowledgements do not validate the timing. The next trial should derive
  the station state transition and send one reply at the firmware-defined
  point.
- **Only the first-fragment `D823/02`**, with corrected date, zero procedure
  ID and the address-01 NMVT after Attach: IBM i still sent all three
  address-56 fragments and an expedited SIGNAL. QA answered the SIGNAL; no
  address-01 BIND; `SNUPRT` and `SNUPRT01` stayed `VARY ON PENDING`. Rules
  out the second `D823/02` as the sole cause, without proving the first was
  correctly timed. Logs: `/tmp/snusnu-printer-qa-first-notice.log`,
  `/tmp/snusnu-printer-router-first-notice.log` on the test host.
- The three LU7 fragments reassemble to 794 bytes: `04 F3` plus a 792-byte
  structured field whose EBCDIC entries name `3486` and `3487` display
  models and `AJLPY...` objects. This is display-side setup on address 56,
  though it may still gate controller readiness. The final fragment's inner
  RH is `01 90 20`; the 5494 Functions Reference RH table defines `90` on a
  request as exception response, so no positive inner response is
  requested. A trial that tried to prepare one was rejected by the library
  and reset its circuit; it did not test printer activation. The next probe
  should establish both the controller exchange completion and the NMVT/VPD
  to remote-device transition.
- **NMVT deferred until after the final address-56 fragment and the second
  `D823/02`:** QA sent `2C 00 ... 41 03 8D` with zero procedure ID and a
  current binary timestamp at 20:41:32; IBM i's positive
  `8B 80 00 41 03 8D` reached QA. Both stayed `VARY ON PENDING` with no
  address-01 BIND. Rules out the immediate-after-Attach timing as the sole
  cause. Logs: `/tmp/snusnu-printer-qa-late-nmvt-corrected.log`,
  `/tmp/snusnu-printer-router-late-nmvt-corrected.log`.
- In that trial and the one before, `WRKACTJOB` showed a `QUSER/SVC` job
  with call stack `QND5MAIN` under `QWTPIPPP`, its job log running for
  `SNUPRT` without an error. The Attach starts the IBM i controller TP; why
  the device stays pending is not explained.
- **Reply-PSID FID2 TH byte 1 `00` instead of `FF`**, matching the reserved
  byte in the 5494 reference and firmware: the corrected PIU crossed LLC and
  IBM i returned `8B 80 00 41 03 8D`. Still `VARY ON PENDING`, no address-01
  BIND.
- **Zero procedure related ID:** IBM
  [SNA Formats](https://www.bitsavers.org/pdf/ibm/sna/GA27-3136-8_SNA_Formats_Jun87.pdf)
  requires zero in an unsolicited NMVT. QA had sent `0001` despite its
  unsolicited flag, and the Go PSID encoder rejected zero. A trial sending
  `2C 00 ... 41 03 8D 00 00 00 00 10 ...` got a positive response; still
  pending, no BIND. The library now requires zero for the unsolicited form.
- **Binary date/time:** the firmware converts BIOS BCD clock fields to binary
  for the Reply-PSID Date/Time subvector. QA's fixed year `26` had been
  encoded as hex `26` (binary 38) and its time was stale. QA now uses the
  current local date and time as binary fields. With this date, zero PRID
  and TH byte 1 zero: same positive response, no address-01 BIND or SCS.
- **`D8 22 00` after Attach:** the late-NMVT trial received an
  `00 52 D8 22 00 ...` GDS. VG0F's receive handler at image `0x1D1D` checks
  the subtype, updates controller state through `0x294D` and invokes the
  station path at `0x900`; for the clock-bearing form `0x1F37` sets the BIOS
  date and time. It builds no immediate reply, so QA's lack of one is not an
  identified missing packet. The `QUSER/SVC` job log after the positive NMVT
  response still showed only `QND5MAIN` running for `SNUPRT`, no error.
- **Guest configuration:** `DSPDEVD SNUPRT01` confirms a 3812 model 1 at
  location `01` under `SNUPRT`; `DSPCTLD SNUPRT` confirms a 5494 remote
  controller for `SNUSNU.SVC`. IBM's
  [5494 configuration guide](https://www.ibm.com/support/pages/configuring-5494-remote-control-units)
  says the controller model field is for reference only, so its model 1
  does not explain the failure despite the probe's XID3 product model 002.
  The last QSYSOPR controller-failure message was at 19:59:09, before the
  corrected 20:01 NMVT trial; the `SNUPRT01 not available` writer message
  was at 13:12:38. Neither is a new rejection of the corrected NMVT.
- The six zero Address List bytes also match the VG15 short-product template
  at raw-image offset `0x1407`. In the power-on builder (`0x5C0..0x833`), the
  only write to the ten-byte Address List after copying the template is at
  output offset `+0x12`, setting the final linear workstation address to
  `01`. This does not show the report reached the closed controller
  application: the
  [5494 Functions Reference](https://bitsavers.org/pdf/ibm/5494/SC30-3533-04_5494_Remote_Control_Unit_Functions_Reference_Rel_3.1_1995.pdf)
  describes workstation notification as travelling on the controller
  session.
- **Vary `SNUPRT01` off and on after the 20:41 trial:** no new address-01
  session. `WRKCFGSTS CFGTYPE(*DEV) CFGD(SNUPRT01)` reported "Powered off or
  not yet available". The logs show only supervisory LLC keepalives after the
  vary-on.
- The V4R4 `QND5MAIN` analysis found an Attach PIP parser at native offset
  `0xCC14`. It walks length-prefixed subvectors and recognizes the four-byte
  `04 D4 07 30` subvector identifying the 5494 controller family. It is part
  of the Attach PIP, not a printer address or power-on record. The
  [research report](https://github.com/friedkiwi/syspass_research/blob/master/docs/sources/ibm-5494-lu62-lu4-printer-wire-protocol.md)
  also gives V5R4 `STRCMNTRC` commands for full LLC and AnyNet captures.

#### Open items at this point

1. Capture the V5R4 `QRMTWSC` control and printer sessions against a
   compatible 5494 or APPC printer peer. The firmware establishes the NMVT
   Reply PSID payload and its inner FID2 PIU. Resident service `13` owns the
   physical send path; its outer framing, dynamic TH/RH fields, IBM i's
   application acceptance and correlation with the parallel printer session
   need a trace.
2. Generalize the router's service-directed BIND admission and both
   transport adapters for the printer's session profile. The concentrator's
   local service registry can open an outbound circuit from its own LU, but
   the router's HPR attachment still rejects unsolicited opens. Verify the
   guest no longer stays `VARY ON PENDING`.
3. Add a reusable Go printer conversation in `sna`, then an embedded
   concentrator adapter that stamps the authenticated owner and source
   CP/LU, persists the raw stream, and acknowledges only durably accepted
   data. The library has the Reply PSID FID2 encoder and an LU4 actor for
   ACTLU, printer BIND and durably accepted FMD chains. The private outer
   device-session record and a reliable spool completion signal are open.
4. Print from the guest through AnyNet and LLC separately, capturing each
   router-to-concentrator circuit and confirming the received spool and both
   renderings. Passing APING or `VFYAPPCCNN` alone is not enough.

The QA-only address-01 handler uses that LU4 actor. It assembles FID3 print
chains inside `D824`, syncs their SCS bytes to a private partial spool, and
publishes an owner-scoped job before answering a completed chain with CD.
Exception-response chains are accepted without an unneeded positive inner
response. CD is a candidate job boundary for the probe, not a verified
separator between two consecutive IBM i spool files. No address-01 chain had
arrived yet.

The rebuilt QA and verbose LLC router ran again on 3 November at 21:38 CET.
IBM i reopened circuit `08788555-a367-4e27-a328-29b44a3056f0`; QA reached
controller management phase 6 and marked its experimental NMVT sent.
`WRKCFGSTS` still showed `SNUPRT` and `SNUPRT01` as `VARY ON PENDING`, and
`WRKDEV` described `SNUPRT01` as "Powered off or not yet available".
Replying `R` to the pending `CPA3387` writer inquiry produced no address-01
PIU or print row; the new QA database had zero print jobs. The last
`CPI5935` controller failure message was at 21:34:12, before this circuit.

### 3 November relay and recovery check

- **NMVT relay proven (20:37 CET, LLC):** `/tmp/snusnu-printer-qa-jobwatch.log`
  records QA's 75-byte NMVT PIU sent on circuit
  `99e70429-3427-43a6-a5c7-6f847f953e59`; the router log records the same
  bytes received over WebSocket and sent as an LLC Ethernet frame. The
  guest's 12-byte positive `8B 80 00 41 03 8D` PIU came back through the
  router to QA. Delivery and response routing are proven, not acceptance of
  the printer identity.
- **Attach allocation byte after `03 20 01` set to `01` instead of `00`
  (`SNUSNU_PRINTER_PROBE_PIP_BYTE=1`):** the first fresh circuit reached XID
  and outer ACTLU, but no controller BIND or Attach. `LLCPRT` later went
  `FAILED`, so the new PIP value was not tested. `VG0F` reads this byte from
  shared memory `1000:C000+8`, which `VG1C` initializes to `00`; the `01` in
  the disk configuration file is a different field. A later runtime change
  to shared memory is not excluded. The next trial should use `00`.
- The probe had ignored the guest's `DACTLU` during the reset; it now
  returns the architected positive DACTLU RU `0E`. The Go pre-commit gate
  passed. After a clean guest IPL the controller did not auto-vary on, so
  the PIP trial waited for an authorized guest sign-on and vary-on.
- **AnyNet:** an existing LU6.2 TCP association cannot carry a separate
  SSCP-PU PIU by changing its FID2 addresses. The
  [IBM AnyNet guide](https://publibz.boulder.ibm.com/epubs/pdf/f1ap6000.pdf)
  describes dependent-LU management as encapsulated SSCP-PU and SSCP-LU flows
  over dedicated `CPSVRMGR` sessions. Whether the 5494-style Reply PSID uses
  that path needs a guest capture; the router rejects the direct NMVT on the
  unrelated LU6.2 association.

### 4 November V5R4 guest and PSID checks

The V5R4 test system runs in the local lab directory; its console uses the
credentials provided with the test system, no external credential. The guest
has `LLCPRT`, `SNUPRT`, and 3812 model 1 printer `SNUPRT01` at location
`01`, with a three-page spool queued. QA and the router ran with verbose SNA
logging. The logs confirm controller BIND, Attach `30 F0 F6 F6`, LU7 traffic
and the host's encapsulated `8090` Request PSID crossed the router both ways.

- **Node and address-01 Reply PSIDs on the direct FID2 management path:**
  IBM i returned positive `8B 80 00 41 03 8D` for both, and for an
  unsolicited address-01 PSID after them. `SNUPRT` became `ACTIVE`;
  `SNUPRT01` stayed `VARY ON PENDING`, and starting its writer gave "Device
  SNUPRT01 not available." No LU4 session or SCS. A positive NMVT response is
  SNA-level receipt, not activation by QND5MAIN.
- **Power-on PSID as an inner SSCP-PU FID3 PIU in controller `D824`:** the
  first attempt reused source sequence `0002` after source traffic through
  `000C`; the corrected one used `000D`. IBM i sent UNBIND FE, sense
  `20020000`. The wrapper was not verified from firmware or capture, so this
  does not identify the required notification. Next: trace the VG15
  service-13 send boundary and the host's controller application receive
  path, and validate the candidate against this guest before the AnyNet
  spool run.
- **TH byte `2E` for the direct NMVT**, matching VG15's direction-bit patch,
  instead of `2C`: IBM i returned `2C ... 8B 80 00 41 03 8D` to the node,
  address-01 and later unsolicited address-01 PSIDs. Printer still `VARY ON
  PENDING`; `DSPJOBLOG JOB(SVC)` showed QND5MAIN running for `SNUPRT` with
  no diagnostic. The direction bit alone is not the missing step.
- **Complete FID2 NMVT PIU inside controller `D824`** (VG15 emits a complete
  FID2 NMVT PIU and the 5494 XID3 advertises no separate SSCP-PU session):
  UNBIND FE, sense `20020000`, right after the
  `00 4F D8 24 2E ... 41 03 8D` record.
  [IBM's SNA sense table](https://public.dhe.ibm.com/ps/products/db2/info/vr6/htm/db2ap/db2ap12.htm)
  defines `20020000` as a chaining sequence error, which prevents delivery to
  the intended component. Open whether real firmware uses a different GDS
  wrapper or conversation state.
- **Triggered by the host's encapsulated `8090` Request PSID:**
  - Positive inner `41 03 8D` response with outer RH `03 91 00`, then an
    address-01 Reply PSID with `03 91 20`
    (`SNUSNU_PRINTER_PROBE_KEEP_PSID_DIRECTION`): UNBIND FE, `20020000`.
  - One outer FMD chain, first RH `02 91 00`, final `01 91 20`, the two
    `D824` records back to back (`SNUSNU_PRINTER_PROBE_CHAIN_PSID`): both
    crossed the router, but the guest opened no address-01 device session.
    It retransmitted its Request PSID and later the controller BIND;
    `SNUPRT01` stayed `VARY ON PENDING`. This does not show whether the
    missing requirement is a different controller application record, a
    different response envelope, or another session-state rule.
  - Neither flag is on in normal concentrator operation.
- **Outer pacing indicator removed from both records (`03 90 20`):** IBM i
  sent no `83 01 00` pacing grant, so QA had to send the Reply PSID
  immediately; UNBIND FE, `20020000`. Waiting for a grant without requesting
  one stalls the probe, and removing the bit alone does not fix the nested
  PSID.
- **Sequence gap:** IBM i sent a long workstation request as PIUs `0007` and
  `0008`, and QA copied `0008` into its next outgoing PIU, skipping `0007`.
  With `SNUSNU_PRINTER_PROBE_TRACK_SOURCE_SEQUENCE=1` (QA-only, off by
  default) QA counts its own controller-session requests. The outgoing
  stream ran `0001` through `000C`: the inner PSID response used `000B`, the
  address-01 Reply PSID `000C`. Still UNBIND FE, `20020000`; the gap is not
  the sole cause.
- **Node Reply PSID as a complete FID2 PIU, DAF/OAF `01/02`, sequence
  `000C`** (`SNUSNU_PRINTER_PROBE_PSID_DIRECT_CONTROLLER`, off by default):
  immediate UNBIND FE, `20020000`, before the device PSID could be sent. The
  same node format on `00/00` had been acknowledged. The controller LU6.2
  session does not accept a bare NMVT PIU in this state. The 5494 manual
  describes the notification that makes IBM i open the address-01 device
  session but does not publish its record.
- **Node Reply PSID from `00/01`, TH `2C`, sequence `0001`**, answering the
  ACTLU IBM i sent from `01/00` (`SNUSNU_PRINTER_PROBE_PSID_SS_LU=1`, off by
  default): negative response, sense `10030001`, echoing `41 03 8D`. IBM's
  [SNA Management Services Reference](https://bitsavers.trailing-edge.com/pdf/ibm/sna/SC30-3346-2_SNA_Management_Services_Reference_198906.pdf)
  defines this sense for an NMVT sent to a PU half-session that does not
  support NMVTs. The PSID cannot go on this SS-LU pair; the positive `00/00`
  replies belong to the separate management path. The missing step is
  controller application state or an unidentified device notification, not
  a FID2 address substitution.
- **Continuous sequence (`000B`, `000C`) and no pacing indicator
  (`03 90 20`) together:** UNBIND FE, `20020000`. Neither explains the
  rejection, alone or combined. The SNA Management Services Reference also
  confirms Query and Reply Product Set ID are separate NMVT requests, each
  with its own SNA response; the inner positive response must not carry
  product data in place of the Reply PSID.
- An IBM [Communications Server for AIX trace](https://ps-2.kev009.com/rs6000/redbook-cd/sg245215.pdf)
  shows a conventional Reply PSID on `00/00`: the host answers
  `8B 80 00 41 03 8D` and then sends ACTLU for the announced dependent LU.
  Our `00/00` acknowledgment is the right kind, but IBM i did not follow it
  with an address-01 ACTLU. The missing condition is specific to the 5494
  controller/device association.

### V5R4 host program extracted from the running guest

The lab guest is self-contained; no other credential or system is needed. At
the signed-in QSECOFR console, these commands saved the V5R4 `QND5MAIN`
object:

```text
CRTSAVF FILE(QGPL/QND5SAV)
SAVOBJ OBJ(QND5MAIN) LIB(QSYS) DEV(*SAVF) SAVF(QGPL/QND5SAV)
```

- The guest FTP service exported it in binary from
  `/QSYS.LIB/QGPL.LIB/QND5SAV.FILE`. The 137 KiB IBM OS/400 save file is at
  `transfer/QND5MAIN.SAVF` in the local, untracked lab directory.
- `syspass_research/tools/savfx.py extract` parsed it into three program
  segments. The object is native PowerPC AS code created for V5R4M0.
- EBCDIC traceback data maps `INVEVENT` to native offset `0x9420`, `PSIDVPD`
  to `0xAB2C` and `WSCINFO` to `0xF850`. These are V5R4 offsets, distinct
  from the V4R4 offsets in the research report.
- The procedure table exposes one native PEP, so `pgmdec.py --code` does not
  emit the internal code span. The span `0x1690` through `0x1139F` is in the
  first extracted segment and can be disassembled directly.

This removed the missing-host-object obstacle to static analysis. It did not
identify the private controller record; `SNUPRT01` was still *VARY ON
PENDING* and no spool had arrived. Next target: `QND5MAIN` input handling
after its Attach PIP parser, correlated with the firmware's `VG02` and `VG15`
device-state paths.

### Isolating the second controller PSID record

- The guest's `QND5ITRM`, `QND5CDIS` and `QND5VRYO` programs were saved and
  extracted with `QND5MAIN` into the local lab's `QND5ALL.SAVF`.
- The firmware's short address-01 PSID template at `VG15` image `0x1407` has
  six zero bytes in the SNA Address List. Its builder patches only the final
  linear address byte at `+0x12`, so those bytes are firmware-defined.
  `VG15:0x10E9` reads a BCD clock through BIOS interrupt `1A` and converts
  each date/time component to binary before sending. QA's zero address
  prefix and binary date/time match.
- **`SNUSNU_PRINTER_PROBE_PSID_ACK_ONLY=1`:** QA sent the positive inner
  response to the controller `D824` Request PSID, outgoing sequence `000C`,
  and withheld the Reply PSID. The router relayed it. No `UNBIND FE`; the
  circuit stayed up more than 40 seconds, waiting. The first response is
  accepted at the controller-session level.
- **`SNUSNU_PRINTER_PROBE_PSID_NODE_NESTED=1`:** the same response followed
  by the firmware-shaped **node** Reply PSID as a `D824`-encapsulated FID3
  NMVT. Immediate `UNBIND FE`, `20020000`, as the earlier combined run did
  with an attached-printer Reply PSID. The fault lies with the second
  controller `D824` record or its sequencing, not the printer status and VPD
  fields. Neither flag is used in normal mode. Next: use the firmware's
  service-13 routing for the Reply PSID, not another invented `D824`
  payload.

### Direct Reply PSID and controller sequence, 4 November

The Release 3.2 firmware routes VG15's Reply PSID through resident service 13
(VG10). VG10's event-4B handler at raw image `0x1F9B..0x1FD3` accepts it only
after its Request PSID state reaches 5, changes the event to D9, and
dispatches to service 14 for the physical address-0 session. VG14 then enters
its fragment sender. This supports a separate management transmission but
not every lower-link envelope byte.

- With `SNUSNU_PRINTER_PROBE_TRACK_SOURCE_SEQUENCE=1`, QA answered the
  encapsulated Request PSID with the next controller-session sequence. A
  direct FID2 printer Reply PSID then got positive `8B 80 00 41 03 8D`. No
  address-01 ACTLU.
- A QA-only branch had skipped the node record when pacing-indicator
  suppression was on; after the fix QA sent the node Reply PSID, then the
  address-01 3812 Reply PSID, and both got `8B 80 00 41 03 8D`. The router
  log shows the request, QA responses and both acknowledgements crossing LLC.
  `SNUPRT` ACTIVE, `SNUPRT01` VARY ON PENDING, no LU4/SCS.
- **Node PSID length:** the VG15 builder at raw `0x4F2..0x5BF` copies 22 plus
  29 bytes, sets the retained body length to `0x2C` (44) and subtracts seven
  from the major-vector length. The old fixture sent all 51 bytes with
  major-vector length `0x2E` (46), including the trailing
  `07 42 EF 00 00 00 00` that VG15 omits. A first fix sent 44 bytes with
  length `0x27` (39); IBM i acknowledged the node record, the address-01
  PSID and an optional later unsolicited power-on PSID. `SNUPRT` ACTIVE,
  `SNUPRT01` VARY ON PENDING.
- That fix was incomplete: VG15's date helper at `0x10E9..0x120C` appends
  `0A 01 08 10` plus six binary date/time bytes at body offset 44 and adds
  ten to the body and major-vector lengths. The complete node PSID has a
  54-byte body and major-vector length `0x31` (49); the fixture now encodes
  it. In the next fresh exchange IBM i acknowledged the complete node PSID,
  the solicited address-01 PSID and the later unsolicited power-on PSID;
  `SNUPRT01` stayed VARY ON PENDING. The node length was not the gate.
- The printer record uses VG15's short hardware-product branch: the builder
  shortens the initial major vector by 25 bytes and appends the same ten-byte
  timestamp, giving `0x3A` (58), matching QA. Whether a 3812 sets the
  firmware's runtime short-branch flag needs device VPD evidence.

### Independent Axis 5470e firmware comparison

The [Axis 5470e firmware 6.30](https://ftp.axis.com/pub/axis/software/prt_srv/5470e/6_30/5470_630.bin)
is an independent implementation of 5494-compatible SNA printing. These are
static firmware observations, not captured traffic.

- SHA-256 `39400ba9e43c3acb2991a02aa4460c43c3d079b0ebc805f36ebe101fe4a665a0`.
  Its zlib stream starts at file offset `0x6CB7A` and decompresses to a
  2,234,490-byte CRIS image loaded at `0x40000000`. The image and a locally
  built CRIS `objdump` are in the untracked lab directory under `firmware/`.
- The image has separate debug strings for the 5494 controller session,
  controller PIUs, the LU 6.2 NWS session and the LU 4 printer.
- At decompressed offsets `0x220F88` and `0x220FC4` are node and
  attached-printer Reply-PSID templates beginning `3C 00 0B 80 00 41 03 8D`:
  Axis builds them as FID3 PIUs on SS-PU address zero. The printer template
  has device status `09 82 04 10 00 00 03 20 01`, with port/station patched
  at runtime. It has **no** fixed 3812 product type; that comes from runtime
  printer configuration.
- The node builder is at CRIS `0x40119D5C`, the printer builder at
  `0x40119DAC`, chosen by dispatcher `0x4011A0EA`. Callers at `0x40113BBE`
  and `0x40114FEE` recognize a Request-PSID and submit the response through
  `0x40110970`.
- That sender has a conditional FID3 encapsulation branch at
  `0x40110A10..0x40110AB0`: when its runtime mode flag is set and the FID3
  address is zero, it copies the FID3 PIU into a GDS with key `D8 24`. A
  compatible product does use a controller-session wrapper, but what sets
  the flag, and the outer LU 6.2 RH, sequence and session addresses, still
  need tracing. This does not make the earlier `D824` trials successful.
- The Axis templates differ from the IBM Release 3.2 templates in length and
  fields. Use them to isolate framing and session-state errors, not as a
  substitute for IBM printer VPD. Next check: the runtime flag at
  `0x40258584` and the wrapper's outer send path, against the V5R4
  `QND5MAIN` controller-session receive path.

### Fresh guest retry with the complete nested node record

After an orderly guest restart, V5R4 activated the LLC circuit but did not
start its LU 6.2 management BIND after ACTLU. The QA-only
`SNUSNU_PRINTER_PROBE_SOURCE_AFTER_ACTLU=1` branch starts source CNOS right
after answering ACTLU. This restored source CNOS, controller BIND, Attach and
the host `D824` Request-PSID exchange. The router log shows the ACTLU
response sent and its LLC receive acknowledgment; the QA log is
`qa-source-after-actlu.log` in the untracked lab directory.

**Two standalone outer requests.** QA returned the positive inner
Request-PSID response, then the **complete** 54-byte node Reply-PSID in
`D824`, with controller sequences `000C` and `000D`:

```text
response: 2e000102000c 039020 000cd824 3c00 8b8000 41038d
node:     2e000102000d 039020 0042d824 3c00 0b8000 41038d ...
```

V5R4 sent `UNBIND FE`, sense `20020000`, right after the second record. The
corrected length does not fix the nested path. The comparison left was the
Axis sender's outer RH/bracket state and session selection, both
runtime-derived.

**One outer FMD chain.** The response used RH `02 91 00` (first in chain) and
the node Reply-PSID `01 91 20` (last in chain). The guest did not UNBIND and
returned an inner positive response inside `D824`:

```text
host: 2e000201000d 039020 000cd824 3c00 8b8000 41038d
```

This was the first V5R4 acceptance of the complete node PSID on the
controller LU 6.2 session. Outer FMD chain framing caused the earlier
`20020000`: two standalone outer requests were not the sequence the host
accepts. The router recorded both requests and the response.

QA then sent the address-01 power-on PSID as another `D824` FID3 record and
got the same inner `8B 80 00 41 03 8D`. `WRKCFGSTS` still showed `SNUPRT`
ACTIVE and `SNUPRT01` VARY ON PENDING, with no address-01 ACTLU, LU4 BIND or
SCS. The printer was not yet associated with the controller application.
Logs: `qa-node54-chain.log`, `qa-node54-printer-after-ack.log` and matching
router logs in the local lab directory. The remaining target was the
device-available notification or state transition, not node PSID framing.

### Solicited printer PSID and parallel device session, 4 November

The unsolicited address-01 Reply PSID above carried procedure ID zero. A
QA-only trial kept the host Request-PSID procedure ID in the printer Reply
PSID instead. IBM i acknowledged the nested NMVT and then sent a separate
host-initiated `QRMTWSC` LU 6.2 BIND (`TH 2D 00 01 02`), which the
unsolicited trial had not produced. This V5R4 bring-up needs the solicited
device record.

BIND response:

1. A mode subfield length of nine for the seven-character `QRMTWSC` name:
   rejected with `0835001C`.
2. Length corrected, still offering the request's `94 43` capability bytes:
   rejected with `08350018`.
3. `90 23` in those two fields: accepted. IBM i immediately sent a
   normal-flow FMH-5 Attach to architecture TP `30 F0 F6 F3`, with PIP data
   ending in device address `01`.

The accepted response is in `sna/lu62/printer_bind.go`, with a
captured-request regression test.

VG10's Attach parser at image `0x8A1A..0x8A7C` compares the incoming
length-prefixed TPN with an eleven-byte entry holding `04 30 F0 F6 F3` at
image `0x8E0A`. The nearby constant is a recognized inbound device Attach
target. The parser selects session type `02`; the device application
behavior after that needed tracing.

QA granted pacing with `83 01 00`. A separate trial also sent a zero-length
FMD request with change direction, `03 90 20`. The router recorded both and
the guest acknowledged them at LLC2. IBM i sent no further device-session PIU
in either trial; `WRKCFGSTS` showed `SNUPRT01` powered off or not yet
available. The missing exchange was the device application's response after
the `30 F0 F6 F3` Attach. Logs: `qa-device-bind3.log`,
`qa-device-attach.log`, `qa-device-turn.log` and matching router logs in the
disposable lab directory.

### Device Attach result and address-01 ACTLU

The firmware's inbound `30F0F6F3` handler is at VG0F image `0x1FEF..0x21C0`,
reached from VG10's `C0` event. It checks the Attach PIP `12F5/12E2` envelope
and address byte, associates the LU 6.2 session with that station, and calls
VG0F `0x22ED` for its result. That builds `00 06 D8 22` plus a two-byte
status, zero on the healthy path: `00 06 D8 22 00 00`. VG10's `B2` handler at
`0x494D` submits it on the device session.

Sending that `D822` result after the pacing grant made IBM i send an
encapsulated address-01 ACTLU, `00 0C D8 24 3D 41 6B 80 00 0D 01 01`. QA
returned the defined ACTLU response. Its first outer reply kept the
controller session's ODAI (`2E`) and IBM i rejected it with `80050000`. QA
now keeps the incoming device-session TH class (`2C`) and reverses DAF/OAF;
that correction awaited a clean rerun. No LU4 BIND or SCS yet. Logs: `qa-device-d822.log`,
`router-llc-device-d822.log` in the local lab.

### Host-created printer and writer result

The clean LLC rerun used the existing V5R4 guest, the verbose Rust router and
`concentrator-qa -printer-probe -sna-debug`. The probe sent the
firmware-derived Reply-PSID with address-01 status
`09 82 04 10 00 01 03 20 01` and 3812 model-001 VPD.

- After the manually defined `SNUPRT01` was removed, IBM i created
  `SVCPRT01` under `SNUPRT`. `DSPDEVD` showed `Automatically created YES`,
  class `*RMT`, type `3812`, model `1`, local address `01`; `WRKCFGSTS`
  showed it varied on. The guest accepted the synthetic device identity and
  tied it to the remote workstation controller.
- The job used output queue `QUSRSYS/SVCPRT01` and created a fresh
  three-page `QPDSPLIB` spool with `DSPLIB LIB(QGPL) OUTPUT(*PRINT)`.
  `STRPRTWTR DEV(SVCPRT01)` started writer job `002809/QSPLJOB/SVCPRT01`.
  After the form-load inquiry was answered `G`, the writer logged that it
  could not allocate `QPSPLPRT` for `SVCPRT01`, then posted `CPA3387`.
- The trace has the device-session Attach to TP `30F0F6F3`, the probe's
  `D822` success reply, and the inner address-01 ACTLU
  `00 0C D8 24 3D 41 6B 80 00 0D 01 01`. The probe replied
  `00 11 D8 24 3D 41 EB 80 00 0D 01 01 00 84 00 00 00`; the host returned an
  outer pacing acknowledgement `83 01 00`. No inner LU4 BIND or SCS arrived
  before the writer's SIGNAL `C9 00 01 00 01` and `CPA3387`.
- Logs: `qa-autocreate.log`, `router-autocreate.log`, `boot-noqnx.log` in the
  disposable lab directory; circuit `3adc54dd-0791-48a4-bcbd-4e32e8aa7687`.
  The pacing acknowledgement does not prove the host took the ACTLU response
  as printer-ready.

Guest checks:

- At 00:29, `WRKCFGSTS CFGTYPE(*CTL) CFGD(SNUPRT)` showed the controller
  `ACTIVE` and `SVCPRT01 ACTIVE/WRITER`. The operator replied `R` to the
  first `CPA3387`; the writer retried and posted a second `CPA3387` at
  00:31:52. `WRKWTR` showed `Waiting on message: Y`. No further printer PIU
  in the QA log. The message says the device is not powered on, varied on,
  or free for the writer; the status rules out a simple vary-on omission but does not
  show which availability check failed.
- The writer job log names the allocation failure as `CPF4128` for
  `QSYS/QPSPLPRT` and device `SVCPRT01`. Its extended text lists a device
  already in use, not varied on, or no APPC sessions, without picking one.
- `DSPMODD QRMTWSC` showed the IBM-supplied 57 sessions and 56 locally
  controlled. The live `LLCPRT/SVC` mode status showed two sessions and two
  conversations (one host-initiated device session, one
  controller-initiated session), limits 57 total, 56 local, one remote. Not
  session-limit exhaustion.
- `WRKOBJLCK OBJ(QSYS/SVCPRT01) OBJTYPE(*DEVD)` showed one `*EXCLRD` lock,
  held by writer `002809/QSPLJOB/SVCPRT01`, and no competing lock. A
  device-readiness/correlation failure was the strongest remaining
  explanation.

### Power-on notification after printer ACTLU

A clean LLC run with `SVCPRT01` sent a second, unsolicited address-01
Reply-PSID right after the host paced the available-printer ACTLU response.
The host acknowledged it with `8B 80 00 41 03 8D`. Writer job
`002822/QSPLJOB/SVCPRT01` started at 08:43:04 and the form-load inquiry was
answered `G`. At 08:45:27 the host sent SIGNAL `C9 00 01 00 01` and
`QSYSOPR` got `CPA3387` again. No LU4 BIND or SCS. Logs: `qa-postactlu.log`,
`router-postactlu.log` in the disposable lab directory; circuit
`a5e87ace-cc28-49e2-9145-033831d50ecd`.

This rules out a missing repeat of the power-on PSID at the ACTLU boundary.
The 5494 reference says a device-on notification also flows on the
controller conversation; the firmware evidence identifies the NMVT sender
but not that private record or its correlation to the device session. Next:
that state transition and the writer's allocation failure.

### Paced ACTLU reaches the LU4 printer BIND

On 2026-11-05 the QA responder began returning outer pacing grant `83 01 00`
for each paced `D824` request before sending the encapsulated response. A
clean LLC run then reached the first address-01 printer BIND from the V5R4
writer:

```text
3D C1 6B 80 00
31 00 07 07 B0 B0 10 81 00 07 B7 B7 00 00 04 C0
00 00 00 00 00 00 00 00 00 00
```

The outer request used `03 91 20`, GDS `D824` and an LU6.2 pacing bit. The
router trace confirms the grant and the response reached the guest; its LLC
receive number advanced across both frames. The host sent the next outer
pacing response.

Response variants against a queued three-page `QPDSPLIB` spool on
`SVCPRT01` (3812 model 1, address 01):

| Trial | Primary FM byte | Code selection | Maximum RU | Result |
| --- | --- | --- | --- | --- |
| `qa-pacing-bind.log` | `B0` | `00` | 512 | UNBIND `32 06` |
| `qa-pacing-bind-delayed.log` | `F0` | `80` | 512 | UNBIND `32 06` |
| `qa-pacing-bind-1024.log` | `F0` | `80` | 1024 | UNBIND `32 06` |
| `qa-pacing-bind-echo.log` | `B0` | `00` | 1024 | UNBIND `32 06` |

Each time the host sent UNBIND about three seconds after the BIND response.
QA now acknowledges that UNBIND. IBM's 5494 reference defines reason `06` as
invalid session parameters; the traces do not show whether the rejected
field is in the inner BIND response or the LU6.2 conversation. No SCS
arrived. All logs are in the disposable V5R4 lab directory.

### V5R4 accepted B7/B7 and sent SCS; paused checkpoint

The writer job log reported `CPF4533` with device response code `6826`;
`DSPMSGD RANGE(CPF4533) DETAIL(*FULL)` defines `6826` as "Bind failure." A
clean LLC trial then echoed the host's BIND request unchanged, including
`B7 B7` (1408-byte RU values). BIND passed and the guest sent an SCS print
stream.

- The first large `D824` record was 1408 bytes, over the old 1024-byte Go
  parser bound. The published 5494 reference allows at most 1024 bytes in
  its printer BIND response; this V5R4 behavior differs. The choice is based
  on this guest, not every 5494 implementation.
- The printer parser now admits a 1532-byte inner PIU within the 1536-byte
  outer LU6.2 RU. The probe grants pacing for each host `D824` record,
  including partial FID3 chains.
- The host sent three large fragments, then ended an outer LU6.2 turn while
  the inner FID3 chain was still marked middle. A `D823/02` continuation
  request at that boundary was acknowledged and four more large fragments
  followed. A second `D823/02` was acknowledged, but no more data arrived.
  The writer showed `Writing: Y`, `Waiting on message: N`; no completed job
  or PDF existed at the pause.
- Logs: `qa-bind-chain-continue.log`, `router-bind-chain-continue.log` in
  the local lab; LLC circuit `79c7e61b-27cc-46c9-a14a-d57d531e0d16`.

The lab was paused at 09:53:56 local time and checkpointed outside Git. The
disks, QA database, compiled QA probe, router config and verbose logs stay in
the local lab directory. QA and router were stopped after the snapshot. The
lab's `RESUME.md` records the restart commands and the blocker. Remaining
work then: complete the spool over LLC, verify its preview and PDF, repeat
over AnyNet.

### LLC acceptance and the production service, 30 November

With the B7/B7 BIND echo, outer pacing grants, owed inner IPRs and the
`D823/02` continuation at an outer change-direction, V5R4 delivered complete
spool files over native LLC.

- `qa-1130-ipr.log` (circuit `f7497a29-c078-4f6b-8c4b-fa5851501090`):
  three files, 11202 bytes in total (`live-2026-11-30-three-files.scs`).
- `qa-1130.log` (circuit `4b786115-415f-4184-b16d-7eda54ad94c8`): each job
  ended at `printer.EndsPrintFile`, stored as three jobs: `DSPLIBL` (571
  bytes, one page), `DSPLIB` (9879 bytes, three pages), `DSPOBJD` (635
  bytes, one page).
- `qa-no-nmvt.log`: without the independent FID2 NMVT and the direct ACTLU
  reply, it still printed (one 571-byte file). Every PIU belongs to an LU 6.2
  session (`SNASVCMG` on 00/02, `QRMTWSC` on 01/02), so the exchange can run
  over a carrier that conveys only session traffic, such as AnyNet.

Each file is framed as:

1. Two only-in-chain definite-response setup chains.
2. A body chain whose paced first element owes an inner IPR at the outer
   turn. A SIGNAL `C9 0001 0001` follows that first element.
3. A closing last-in-chain definite-response record.

When the writer ended, the host sent an inner LU 4 `UNBIND 32 01`, then
`DACTLU`.

#### The accepted exchange

The production concentrator runs this exchange. The transport-independent
state machine is `sna/services/printer/rws`. Its tests replay the captured
host records from all three runs (`sna/services/printer/rws/testdata`) and
require every controller PIU to match the capture byte for byte, sequence
numbers included:

1. XID3 with the 5494 model 002 Product Set ID.
2. Host `SNASVCMG` BIND, `QRMTWSC` CNOS (57 sessions), BIS and UNBIND,
   started by `STRMOD`.
3. The controller's own `SNASVCMG` BIND on LFSID 0200, source CNOS (one
   source and 56 target winners), BIS and UNBIND.
4. Controller `QRMTWSC` BIND and the `30F0F6F6` Attach with the VG0F PIP;
   the controller session then uses its own send sequence numbers.
5. Address-56 LU 7 setup: ACTLU, BIND echo, Query and `D821/10` replies,
   the `D823/02` first-fragment notice and `D822/10` replies, UNBIND and
   DACTLU.
6. Host Request PSID on address 00: positive response (outer RH `02 91 00`)
   followed by the nested node Reply PSID (`01 91 20`); after the host
   accepts it, the solicited address-01 3812 Reply PSID (`03 90 20`).
7. Host device BIND (accepted response in `sna/lu62/printer_bind.go`),
   `30F0F6F3` Attach with PIP address 01, answered with grant and
   `D822 0000`. Device-session replies reuse the request's sequence number.
8. Inner address-01 ACTLU, LU 4 BIND echo (B7/B7), SCS chains, SIGNAL
   responses, inner UNBIND and DACTLU.

Each chain element is appended and synced before any response, IPR or
continuation that acknowledges it. The file is committed with `savePrintJob`
for the circuit's authenticated owner before the closing definite response.
A partial file is discarded when the circuit, the device session or the
printer's LU 4 session ends.

QA probe options this exchange does not use:

- Enabled in the successful runs but never exercised: `SOURCE_AFTER_ACTLU`,
  `DIRECT_ACTLU_REPLY`, `PSID_NODE`.
- Proved unnecessary: `NMVT_AFTER_CONTROLLER_POWER_ACK` (the independent
  NMVT).
- Off: `BIND_AFTER_ACTLU`, `SOURCE_UNQUALIFIED`, `PASSIVE_SOURCE_BIND`,
  `NMVT`, `NMVT_AFTER_ATTACH`, `NMVT_AFTER_LU7`, `PSID_DIRECT`,
  `PSID_DIRECT_CONTROLLER`, `PSID_SS_LU`, `PSID_FID2_NESTED`,
  `PSID_POWER_NESTED`, `PSID_POWER_AFTER_REPLY`, `PSID_ACK_ONLY`,
  `KEEP_PSID_DIRECTION`, `NO_PACING_INDICATOR`, `PIP_BYTE`,
  `DEVICE_RETURN_TURN`, `DEVICE_RETURN_TURN_RQE`.

The probe stays available for experiments with `-printer-probe`.

#### ENDMOD and STRMOD

`ENDMOD` of `QRMTWSC` makes IBM i send a CNOS reset (all limits zero, drain
bytes `02 10`), captured on circuit `404663a8-ff04-4e0c-9cda-dbbc5666d998`.
The probe rejected it and reset the circuit; IBM i then reported *Mode
QRMTWSC already started* until `LLCPRT` was varied off and on. The production
controller accepts the reset with a positive reply, ends its controller
session and waits for the next `STRMOD`.

The first live production run (`qa-prod.log`, `router-prod.log`, circuit
`52c946de-d42e-473c-88f2-ebef44fcb2c1`) stored a 571-byte and a 9879-byte
file, then exposed three faults around `ENDMOD`/`STRMOD`:

- **Our UNBIND had three zero bytes before the FQPCID; IBM i's has four.**
  V5R4 answered every such UNBIND, including the source `SNASVCMG` UNBIND of
  all earlier successful runs, with sense `10020000` (RU length error). The
  controller now sends IBM i's form and treats any response as ending the
  session.
- **The device session survived the reset.** The reset arrived on a
  management session at 02/02, because the device session held 01/02. IBM i
  kept the device session and, after the new controller session and PSID
  exchange, sent the next file's inner LU 4 BIND on it (sequence `0014`)
  without a new device BIND or Attach. The controller had dropped the device
  state at the reset and ignored the BIND. A CNOS reset only drains the mode,
  so the controller now keeps each session, and the device session's printer
  state, until that session is UNBINDed. An inner UNBIND or BIND also clears
  any inner IPR owed to the previous LU 4 session.
- **Unknown `D822`.** The host's `D822` controller status record opens an
  outer chain whose last element is the Request PSID `D824`. It is now
  accepted without a reply instead of being logged as unknown.

`sna/services/printer/rws/testdata/v5r4_llc_endmod.txt` replays that run up
to the new LU 4 BIND; a test continues with the BIND and a further file. A
live rerun (`qa-prod2.log`) confirmed both fixes: IBM i answered the
corrected UNBINDs positively, and after `ENDMOD`/`STRMOD` with the device
session still bound, the next file was stored.

#### AnyNet changes

The Rust MPTN relay carries the guest's sessions to the production
controller on one native circuit.

- **RU size.** A live run (`router-anynet3.log`, 2026-11-30T10:44:41Z)
  reached the inner ACTLU, but V5R4 asked for 1536-byte inner RUs (`C7 C7`,
  not the `B7 B7` it uses over LLC). The controller answered `B7 B7` and IBM
  i sent inner `UNBIND 06`, the same failure LLC showed before the BIND was
  echoed. The controller now echoes `C7 C7` and accepts inner RUs up to 1536
  bytes.
- **Records across RUs.** Such a `D824` record is 1545 bytes, longer than one
  1536-byte outer RU. As in any LU 6.2 conversation, its two-byte length
  covers the whole record, which continues into the next RU of the same
  outer chain. The controller assembles records across outer chain elements
  and splits RUs that hold several. The concentrator reassembles FID2
  segments (TH mapping field) from the relay's 1496-byte BTU and segments any
  longer reply. Tested with synthetic records, then exercised live.
- **BIND byte 25.** `sna/lu62` accepts BIND byte 25 without the adaptive
  pacing indicator: V5R4 sets `40` there on LLC, while its AnyNet node sends
  `00` in the BIND it carries over TCP62. Responses echo the request's value.

### AnyNet acceptance, 2026-11-30

Setup:

- The guest's `ANYSVC` AnyNet controller, with `LLCPRT` varied off.
- The release router running `sna_router/examples/prtguest-anynet-relay.toml`
  on `10.99.4.11` (TAP `sol10`).
- The production concentrator service.

IBM i completed management, controller and device sessions and printed three
spool files: 9879 bytes/3 pages (the same `DSPLIB QGPL` listing as over LLC),
571 bytes and 454 bytes. The trace (`router-anynet4.log`) shows the inner
LU 4 BIND echoed with `C7 C7`, and five 1545-byte records carried as FID2
first/last segment pairs and reassembled. **The acceptance target is reached
over both LLC and AnyNet.**

### Varying the 5494 controller off and on

`VRYCFG SNUPRT *OFF`, with `LLCPRT` and the mode left alone (V5R4 and V4R4
over LLC, `router-llc-final2.log` and `router-v4r4-final.log`), produced:

1. The writer's inner UNBIND and DACTLU.
2. DFC `LUSTAT 0006`, then `BIS`, on the device session.
3. An expedited `SIGNAL C9 0001 0001` on the controller session.

The controller answered the SIGNAL but neither the BIS nor the request for
the turn. IBM i never ended the sessions, and after `*ON` the controller
stayed *VARY ON PENDING*; `STRMOD` was a no-op.

First fix:

- A host `BIS` is answered with the controller's own (`4B B0 00 70`, the
  form IBM i uses) on either session.
- After a SIGNAL on the controller session, the controller gives up the turn
  it holds with an empty change-direction request (`03 90 20`). It tracks
  the turn: the host's last PSID acknowledgement passes it to the
  controller.
- A host UNBIND of the controller session no longer waits for `STRMOD`.
  While the mode stays started, the controller re-binds after 5 s, doubling
  to 60 s, and redoes the Attach and PIP.
- A negative BIND response, an FMH-7 (such as `08640000` while `SNUPRT` is
  varied off) or a `D822` with a nonzero status word (VG0F image `0x1D2A`)
  counts as a refusal: the controller UNBINDs and retries. A `D822` with
  status zero resets the backoff. A CNOS reset still waits for `STRMOD`.
- Tested with the captured vary-off records and a simulated refusal; it was
  awaiting a live rerun on both guests.

Live triage found two more constraints:

- IBM i drops an idle LLC link about 30 s after its last session ends
  (`CRTCTLAPPC` default `DSCTMR(170 30)`). Retry delays of 40 s and 60 s
  outlived the link (circuit `1023c1df`: guest DISC 30 s after our UNBIND).
- Each refused controller Attach starts a `QND5MAIN` job that polls for 5 s,
  sends `CPF9357` reason 1, ends abnormally with a job log, and only then
  returns `D822` status `8912` (trailer: the failing job's qualified name)
  followed by FMH-7 `08640000` with RH `09 80 01` (conditional end bracket).
  `8908` corresponds to `CPF9360`/`CPF9355`/`CPF9369`. An UNBIND sent on the
  `D822` could cross that FMH-7.

Current behavior on a refusal:

- The controller keeps the controller session bound, waits for the FMH-7 (at
  most 10 s), and retries with a new Attach on the same session, continuing
  its sequence numbers. An FMH-7 with conditional end bracket ends the
  conversation's bracket, not the session, and a bound session keeps the
  link from idling out.
- Only when no FMH-7 arrives, or the host ends the session, does it UNBIND
  and re-BIND.
- Delays are 5 s, 10 s, then 20 s. After 6 consecutive refusals it UNBINDs,
  stops, and logs the last `D822` status and job name. A new host management
  BIND (`STRMOD`) or device BIND resumes it.

A re-Attach on a session whose previous conversation IBM i refused has been
observed live: see below.

### REQMS at vary-off and the new conversation at vary-on

After a clean IPL, the 2723cda build ended the writer and varied `SNUPRT`
off. The vary-off now returned promptly on both guests, but the vary-on did
not bring the printer back (`qa-final5.log`, `router-llc-final5.log`,
`router-v4r4-final5.log`). On vary-off IBM i:

1. Ended the printer (inner DACTLU).
2. Sent DFC `LUSTAT 0006` with CEB and BIS on the device session, and
   UNBOUND it.
3. SIGNALled for the controller-session turn.
4. Sent, on the controller's SS-PU address:

```text
2e000201000f 039020 0011d824 3c00 0b8000 410304 0000 0000 84
```

This is REQMS (Request Maintenance Statistics, `X'410304'`): CNM header zero,
byte 7 `84` = reset indicator and type 4 (PU-dependent data). The 5494
Functions Reference (SC30-3533, "REQMS" and "RECFMS") says the 5494 answers
REQMS with RECFMS (`X'410384'`) carrying the formatted error log and
counters: the CNM header echoed, byte 7 with the solicitation bit and the
type, node identification block number `X'073'`, two reserved bytes, and for
type 4 `X'FF'` followed by only the nonzero counters and then the error log.

The controller ignored the request, and IBM i kept the controller session
bound. On vary-on it SIGNALled again and sent `LUSTAT 0006` with RH
`4B 90 01` (conditional end bracket) on the controller session, ending the
old conversation, then waited for the 5494 to start a new one.

Fixes:

- The controller answers REQMS types 1 and 4 with a positive response and a
  RECFMS with no counters or log entries, in one outer chain that returns the
  turn.
- A conditional end bracket on the controller session, other than one
  carried by an FMH-7, ends the controller conversation. The controller
  restarts its refusal count and sends a new Attach on the still-bound
  session after 5 s.
- After `ENDMOD` and `STRMOD`, the same capture shows IBM i refusing each new
  Attach (`D822` `8908`, FMH-7 `08640000`) and answering our positive
  response to that FMH-7 with `UNBIND FE`, sense `200E0000` (response
  correlation error). The controller no longer responds to that FMH-7.

`TestVaryOffREQMSAndVaryOnReattach` replays the captured V5R4 circuit
(`testdata/v5r4_llc_vary_off.txt`) through the vary-off SIGNAL and continues
with the captured REQMS and vary-on records.
