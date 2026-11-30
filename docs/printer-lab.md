# SNUSNU.PRINTER interoperability lab

The acceptance target is a spool from an IBM i system, carried over
both AnyNet and LLC through a router to the embedded concentrator printer,
then visible as fixed-pitch text and downloadable as a greenbar PDF.
**Acceptance was reached on 2026-11-30 over both LLC and AnyNet**: complete
V5R4 spool files reached the production concentrator service and were
stored, previewed and rendered as PDF. The service and its setup are
described in [Printing from IBM i](printer.md). The sections below record
the lab history in order; the last sections describe the accepted exchange
and the AnyNet run.

## Printer protocol

The IBM [5494 remote workstation controller setup](https://www.ibm.com/support/pages/configuring-5494-remote-control-units)
requires an APPC controller and a separate remote workstation controller on
IBM i. Its LU 6.2 sessions use mode `QRMTWSC`, with a controller-management
session and printer sessions. A printer device can be `3812` model `1` with
class `*RMT`, attached to the remote workstation controller. The host sends
SCS in encapsulated LU 4 PIUs. [RFC 4777 section 11](https://www.rfc-editor.org/rfc/rfc4777.html#section-11)
describes TN5250E printer records and does not apply to this SNA path.
[Microsoft's APPC printing documentation](https://learn.microsoft.com/en-us/host-integration-server/core/as-400-appc-printing1)
describes SCS and optional Host Print Transform. The first implementation
target is SCS text; an HPT or IPDS stream needs a separate renderer.

The [IBM 5494 Functions Reference, chapter 8](https://bitsavers.trailing-edge.com/pdf/ibm/5494/SC30-3533-02_5494_Remote_Control_Unit_Functions_Reference_Rel_2.0_199311.pdf)
settles the session direction: the 5494 first negotiates session limits with
CNOS and initiates the controller BIND. It then reports a powered-on printer;
IBM i validates the device and initiates a second LU 6.2 BIND for that printer.
LU 4 printer traffic is encapsulated inside the LU 6.2 device session. The
firmware shows that the power-on report is built as an NMVT FID2 PIU and
submitted to a resident session service. The final framing produced by that
service has not been recovered. The service needs the controller conversation
and the power-on report before a writer can send spool data.

The transport-independent Go `sna/services/printer` package now parses the
IBM-defined inner LU 4 FID3 PIU header, classifies a printer BIND, builds
candidate ACTLU and printer BIND responses, and renders common SCS fixed-pitch
text. It also parses and emits the observed private `D824` controller GDS
around one complete inner PIU, rejecting mismatched lengths and keys. Its LU 4
device state advances through ACTLU and BIND only after each
prepared response is acknowledged by the transport. The outer device-session
envelope remains outside that state machine. The package also encodes the
short, hardware-only NMVT Reply Product Set ID used
to announce a powered-on printer, with runtime SNA address and VPD supplied by
the caller. The candidate ACTLU response has now been exercised against the
guest for both station 56 and printer address 01. The address-01 response was
delivered over LLC and acknowledged at the outer SNA level, but the host did
not send the subsequent LU 4 printer BIND. VG15 itself adds no LU 6.2 GDS
envelope to the NMVT; the resident session service's final wire framing and
runtime FID2 TH/RH still require a physical-controller capture.
The package does not perform APPC session management, store jobs, or produce a
PDF. The concentrator now has owner-scoped durable raw SCS storage,
a searchable print list, a monospace preview, and a greenbar PDF writer. These
are not connected to a live 5494 printer conversation yet. The renderer
retains no information about font, forms, or graphics orders, so raw SCS is
stored with each preview.

The reusable `sna/lu62` package also constructs candidate `QRMTWSC` CNOS and
controller BIND requests with dynamic LU names, CP name, and FQPCID. The 5494
CNOS helper requests one source-controlled controller session and up to 56
target-controlled device sessions, matching the firmware's count direction. Its
CNOS reply validator checks the accepted-pending service, mode, session limits,
and reversed FID2 addresses before the controller can proceed. Outbound CNOS
uses the 15-byte FMH-5 Attach observed in the 5494 firmware; the parser also
accepts the 12-byte form captured from V4R4. Its
binary architecture-TP Attach parser can retain the controller TPN
`30F0F6F6` without treating it as an EBCDIC application name. The CNOS and
controller BIND requests have been accepted by a live V5R4 guest over AnyNet.
The library now
offers a candidate controller Attach from the mutable work area and appends
the 18-byte allocation/PIP record built by VG0F. That PIP is fixed except for
one runtime controller-table byte, which the caller must supply. The firmware
proves the TPN overwrite, PIP construction and append length; the QA probe's
Attach was positively acknowledged by V5R4. Sending the NMVT on the
network-management path remains to be implemented.

IBM's [LU 6.2 guide](https://www.ibm.com/docs/en/SSLTBW_3.1.0/pdf/istp620_v3r1.pdf)
defines both basic and mapped FMH-5 conversation forms. The parser accepts
either form. The Release 3.2 controller template uses the basic `D0` form;
its complete runtime PIP and transmitted Attach still need a trace.

## V5R4 guest setup and probe

The writable V5R4 B clone from the [EE APING lab](ee-aping-lab.md) has a
`5494` remote workstation controller `SNUPRT`, remote location `PRINTER` in
NETID `SNUSNU`, and a `3812-1` remote printer device `SNUPRT01` at address
`01`. The guest accepted these commands, varied the controller on, and
submitted a writer for `SNUPRT01`:

```text
CRTCTLRWS CTLD(SNUPRT) TYPE(5494) MODEL(1) LINKTYPE(*NONE) RMTLOCNAME(PRINTER) RMTNETID(SNUSNU)
CRTDEVPRT DEVD(SNUPRT01) DEVCLS(*RMT) TYPE(3812) MODEL(1) LOCADR(01) CTL(SNUPRT) FONT(11)
ADDCFGLE TYPE(*APPNRMT) APPNRMTE((PRINTER SNUSNU SNAB SVC SNUSNU *NONE *NO))
VRYCFG CFGOBJ(SNUPRT) CFGTYPE(*CTL) STATUS(*ON)
STRPRTWTR DEV(SNUPRT01)
```

The command forms above summarize values entered through the V5R4 prompts;
use the prompts to confirm syntax before replaying on another release. The
guest reported `SNUPRT` and `SNUPRT01` as **VARY ON PENDING**. A `DSPLIB
LIB(QGPL) OUTPUT(*PRINT)` spool was requested after setting the job output
queue to `SNUPRT01`; no printer data was observed at the concentrator.

The initial `RMTLOCNAME(PRINTER)` above was corrected to `SVC` on the
isolated guest with `CHGCTLRWS CTLD(SNUPRT) RMTLOCNAME(SVC)`. IBM's
[5494 configuration guide](https://www.ibm.com/support/pages/configuring-5494-remote-control-units)
shows that the remote workstation controller's location is the 5494 CP
name, matching the APPC controller's remote CP. The guest's `LLCPRT` and
`ANYSVC` APPC controllers both name `SNUSNU.SVC`; `DSPCFGL CFGL(QAPPNRMT)`
confirmed a `SVC` remote-location entry for the guest's local LU
`SOLNET.S1054504`. A separate `SNUSNU.PRINTER` LU remains advertised for
the user-facing printer service. This correction did not by itself vary
`SNUPRT01` on.

An isolated QA concentrator advertised `SNUSNU.PRINTER` as LU 6.2 using a
diagnostic handler. A V5R4 `VFYAPPCCNN` to that LU sent a successful HPR
RouteSetup, then exposed two independent gates:

1. The router's HPR session adapter rejects the service-directed
   `SNASVCMG` BIND because its exception names only `SNUSNU.PING`
   (`ManagementBind`).
2. Widening that exception to `SNUSNU.PRINTER` in a disposable probe build
   produced a real WebSocket circuit to local route `3`. The Go endpoint then
   rejected the BIND because its standalone LU 6.2 responder also names only
   `SNUSNU.PING` (`unsupported user LU 6.2 BIND`).

The repository now has a QA-only `-printer-probe` endpoint which advertises
`SNUSNU.PRINTER`, completes link XID, and logs incoming FID2/session records.
Run the QA binary with `-printer-probe -sna-debug` to record full protocol bytes
and internal circuit state to stderr. The production service still does not
advertise PRINTER or accept printer BIND. The earlier temporary router changes
live only in `/tmp/snusnu-printer-probe`. That probe used EE to
establish a known route baseline; it did **not** test the required AnyNet or
LLC routes. The pending controller also shows that advertising a passive LU
does not itself make a 5494-like printer available to the guest. The service
must initiate the controller session and accept the host-initiated printer
session, including `QRMTWSC` application records.

The QA binary can also take `-printer-probe-dial NETID.LU` to make one
outbound native DLC circuit open when the guest LU is advertised. An isolated
V5R4 clone on `sol10` now uses `SOLNET.PRTGUEST` as its CP,
`SOLNET.S1054504` as its default LU, and `10.99.6.2` as its IP address. Its
`ANYSVC` AnyNet controller targets `SNUSNU.SVC` through a router listener at
`10.99.6.1:397`. A `VFYAPPCCNN` to `SNUSNU.PRINTER` emitted real SNASVCMG and
user TCP62 Connect requests. The router admitted both after separating the
FQPCID CP name from the LU name; the user request opened a native DLC circuit
to the QA printer probe. A separate QA outbound circuit reached XID3 with the
same router. These are connection probes, not printer traffic. The QA probe
now completes native SNASVCMG BIND, CNOS, BIS, and UNBIND with the router's
responder. The router then completes a separate outbound AnyNet management
exchange with the isolated V5R4 guest. The guest's positive BIND response
used instance marker `25`, which the TCP62 validator now accepts. The next
QA controller BIND reached the router and exposed its fixed default-mode
profile restriction. The router now accepts the 5494 controller BIND profile,
and the guest has acknowledged that BIND and the following Attach. NMVT and
the address-01 LU4 data path still need completion before a spool file can be
accepted.

The original V5R4 B guest still has an `ANYPRT` controller varied off because
its active `EETOA` low-entry-node controller already targets `SNUSNU.SVC`
(CPD2628 reason 00002217). It was left untouched. An LLC null XID sent to
that guest elicited no response; the isolated clone is the current capture
target for both media.

## Remaining acceptance work

### Recovered V5R4 lab, 2026-11-04

After the recovered guest's controller and writer were reset, a solicited
printer PSID inside the controller `D824` exchange made IBM i initiate a
second, host-controlled `QRMTWSC` LU 6.2 BIND. IBM i accepted the candidate
device BIND response and sent an Attach to TP `30F0F6F3`. A firmware-derived
`D822/0000` reply advanced it to an encapsulated address-01 ACTLU. The QA
responder returned the IBM-defined available-printer RU
`0D 01 01 00 84 00 00 00` on the host-initiated outer session (TH class
`2C`). The verbose router trace confirms delivery to IBM i and its positive
outer SNA acknowledgment. `SNUPRT` became `ACTIVE` and `SNUPRT01` became
`VARIED ON` on the guest.

The guest printer writer then took a three-page `QPDSPLIB` file from the
`SNUPRT01` output queue. Its first operator inquiry requested loading form
type `*STD`; replying `G` advanced the writer to `WTR`. No inner address-01
LU 4 BIND or SCS data followed. About a minute after the ACTLU exchange,
IBM i reported `CPA3387` (device not available) to the writer. A new
solicited/unsolicited PSID pair, an unsolicited power-on PSID after ACTLU,
and setting the NMVT solicited flag were each acknowledged but did not elicit
the LU 4 BIND. A diagnostic SS-LU `LUSTAT 00010000` after ACTLU caused
IBM i to end that device session with `UNBIND FE` and sense `20020000`;
the diagnostic was removed. These are QA probe observations over LLC, not
successful printer delivery. The next gate is the device-session behavior
after ACTLU, or a guest-side reason for withholding the LU 4 BIND.

Further clean-IPL LLC trials compared the available-printer ACTLU response
with the firmware fallback response that reports the printer powered down
(`0D 01 01 00 84 20 00 00`). After IBM i acknowledged that response, QA sent
an SS-LU `LUSTAT 00010000` on normal flow with change direction in the inner
RH (`3C 41 4B 80 20`). One trial sent it immediately; another waited five
seconds. The verbose router trace confirms delivery of both variants to the
guest. Neither caused an immediate `UNBIND FE`, and IBM i showed
`SNUPRT01 VARIED ON`. The writer still claimed the queued three-page file,
then raised `CPA3387` (device unavailable) without sending a LU 4 BIND or SCS
data. The timing variant therefore did not establish printer readiness.
Both variants were QA-only probes and were removed from the Go worktree.
The disposable lab retains `qa-off-ready-clean.log`,
`router-off-ready-clean.log`, `qa-off-ready-delay-clean.log`, and
`router-off-ready-delay-clean.log` for comparison.

A subsequent clean-IPL trial changed only the outer ACTLU reply RH from
`03 91 20` to `03 90 20`; the inner available-printer response remained
`3D 41 EB 80 00 0D 01 01 00 84 00 00 00`. The verbose router logged the
reply arriving over WebSocket, transmitting it on LLC2, and receiving the
guest's LLC RR. IBM i accepted the printer as `ACTIVE/WRITER` and took a
queued `QPDSPLIB` file, but sent no LU4 BIND or SCS. About three minutes
later it sent SIGNAL `C9 00 01 00 01` and raised `CPA3387` again. Clearing
the outer pacing indicator did not establish printer readiness. The QA-only
change was removed; the disposable traces are `qa-actlu-no-pi.log` and
`router-actlu-no-pi.log`.

The next QA-only trial sent an independent SSCP-PU Reply PSID after the
address-01 ACTLU, using TH `2C 00 00 01` and the 5494-derived NMVT body.
V5R4 acknowledged the ACTLU envelope, then rejected the separate PSID with
negative SNA sense `10030001` against `41 03 8D`. Sending it immediately
after ACTLU therefore does not make the printer available. The verbose LLC
router confirmed both records reached the guest. The trace files are
`qa-direct-psid.log` and `router-direct-psid.log`.

A variant that deferred the independent PSID until the ACTLU envelope's
positive SNA acknowledgment could not be exercised: subsequent controller
startups sent a different first application record, `D822 89 08 F8 00 ...`,
followed by `07 07 08 64 00 00 00`, instead of the earlier `D822 00 00 EC ...`
form. The 5494 firmware's VG0F handler at image `0x1D2A..0x1D80` requires
the word at D822 offset `+4` to be zero for its success path; a nonzero word
is copied into its error state and posted to VG10 as event B1. This is a
firmware-observed branch, not a decoded IBM i reason for `89 08`.
`qa-direct-psid-ack.log`, `qa-cold-direct-psid-ack.log`, and `qa-noqnx.log`
preserve these runs. A clean IPL with QA and the router disconnected until
sign-on did not by itself restore the zero-status form. The guest's
auto-created `QNXDEV` 3287 device at address 01 was varied off and removed
for a separate conflict test; that run reached XID/link activation but not
the controller application record. No spool was received in these trials.
After removing `QNXDEV`, the next isolated IPL was started with QA and the
router disconnected until sign-on. The guest completed XID3 and the router
reported link ready, but no ACTLU followed. `WRKCFGSTS` showed `LLCPRT` and
its `SVC` device as `VARY ON PENDING`; an explicit
`STRMOD SVC SVC MODE(QRMTWSC) RMTNETID(SNUSNU)` completed but produced only
the source session's UNBIND. The guest history log recorded that LLCPRT had
contacted the Ethernet line and SVC had varied on, without a later specific
SNA failure reason. This run is `qa-noqnx.log` / `router-noqnx.log`. Removing
the auto-created device therefore has not demonstrated a restored printer
startup.

A later `STRMOD` retry let IBM i initiate the management CNOS. The QA
responder accepted that CNOS and BIS, then, with its QA-only
`PASSIVE_THEN_SOURCE` option, initiated the 5494 source CNOS itself. This
reached the controller BIND and Attach, the solicited printer PSID, the
host's parallel device BIND and Attach, and address-01 ACTLU. Both the
verbose QA log and verbose LLC router log show the ACTLU response returning
to IBM i; the guest sent a positive outer SNA response. This run is
`qa-passive-then-source.log` / `router-passive-then-source.log`.

The ACK-timed independent PSID in that run was rejected with sense
`80050000` because its FID2 destination/source address pair did not name an
active session. A subsequent clean retry removed that PSID entirely and
again reached the same ACTLU response, with a positive outer acknowledgment.
No LU4 printer BIND followed. The active `SNUPRT01` writer selected a
three-page `QPDSPLIB` spool but remained in `QDMCOPEN`/`QWPOPEN`/`QT3REQIO`.
After about two minutes IBM i sent a SIGNAL and posted `CPA3387`: device
`SNUPRT01` was unavailable because it was not powered on, varied on, or was
in use. `WRKCFGSTS` showed the device varied on, so the printer-ready state
is still missing. The clean trace is `qa-actlu-clean-retry.log` /
`router-actlu-clean-retry.log`. Neither run received SCS print data.

A QA-only combined probe then sent an independent printer NMVT immediately
after IBM i positively answered the controller-conversation power-on report.
IBM i positively answered the independent NMVT too, initiated the parallel
5494 device session, and separately sent a direct FID2 ACTLU with
`DAF=01/OAF=00`. That direct ACTLU appears to belong to the auto-created
`QNXDEV` under APPC controller `LLCPRT`; the QA endpoint had previously
ignored it. A new opt-in QA response returned the documented available
printer ACTLU RU on the reversed FID2 addresses, while the encapsulated
address-01 ACTLU on the 5494 device session was also answered. `QNXDEV`
nevertheless remained `VARY ON PENDING`, and no LU4 printer BIND followed.
The independent NMVT path still does not establish the 5494 printer's ready
state. The paired traces are `qa-combined-psid.log` /
`router-combined-psid.log` and `qa-direct-actlu.log` /
`router-direct-actlu.log` in the disposable lab directory.

To isolate `QNXDEV`, the disposable V5R4 guest's `LLCPRT` APPC controller
was changed to `AUTOCRTDEV(*NONE)`, and the auto-created `QNXDEV` was removed.
The next LLC activation still completed source CNOS, controller BIND/Attach,
both PSID acknowledgments, the host's device BIND/Attach, and the encapsulated
address-01 ACTLU. The router and QA debug logs show the available-printer
response delivered to IBM i and positively acknowledged. No direct FID2
ACTLU or `QNXDEV` appeared in this run. `WRKCFGSTS` showed `SNUPRT01` Active,
but the writer received `CPA3387` at 23:53:29, with no LU4 BIND or SCS in the
trace. Removing the APPC auto-created device therefore does not by itself
establish 5494 printer readiness. This run remains in `qa-direct-actlu.log`
and `router-direct-actlu.log`, circuit
`1fdf212d-5680-409d-b81f-2439f4c8d7c5`.

A final QA-only LLC trial changed the outer device-conversation response to
the encapsulated ACTLU from `03 91 20` to `03 80 20` (definite response,
without the pacing flag). The verbose router delivered that record, but IBM i
sent no outer response, LU4 BIND, or SCS. After roughly two minutes it sent
SIGNAL `C9 00 01 00 01` and posted `CPA3387` again. The trial is preserved in
`qa-definite-device.log` and `router-definite-device.log`, circuit
`6fcb47ea-4e01-4d8d-aaa5-7b4faeb04b59`; the experimental Go change was
removed. Altering that outer response mode alone does not solve readiness.

The firmware's NMVT sender begins with FID2 class `2C` before its resident
session service patches runtime addressing. A further QA-only LLC run used
`2C 00 00 00` instead of `2E 00 00 00` for the independent Reply-PSID.
IBM i positively answered it and proceeded through the same device BIND,
Attach, and encapsulated address-01 ACTLU. The writer again posted `CPA3387`
without a LU4 BIND or SCS record. The trial's synthetic zero addressing and
VPD prevent treating either FID2 form as the real 5494 wire form. The trace is
`qa-host-assigned.log` / `router-host-assigned.log`, circuit
`9f8a5c66-e63f-432e-8597-5dd5acc0e5d6`; the QA flag was removed.

Warm controller reactivation also exposed a second startup form: IBM i sent
`D822` data beginning `89 08 F8` followed by `07 07 08 64 00 00 00`. The QA
probe does not decode that form and the activation stopped there. Clean IPL
and an explicit controller vary-off/on returned the longer `D822` form used
by the current probe. The short form needs a separate firmware/host analysis;
it must not be treated as an address-01 printer record.

After the host power loss, a fresh writable V5R4 clone was booted and signed
in using the lab image's existing QA account. The source image was left
untouched. The clone uses `SOLNET.PRTGUEST`, `SNUSNU.SVC`, a 5494 remote
controller `SNUPRT`, and a `3812-1` printer `SNUPRT01` at location `01`.
The verbose LLC router and QA concentrator again completed XID3, source
`QRMTWSC` CNOS, the 5494 controller BIND, and the `30F0F6F6` Attach.
The guest then sent its address-56 LU7 setup traffic. A three-page `QPDSPLIB`
spool is queued on `SNUPRT01`; the device is still `VARY ON PENDING`, so no
address-01 LU4 BIND or SCS print data has been received.

On this clone, `STRMOD` reported a route-selection error when the remote
network identifier was omitted. The explicit command
`STRMOD SVC SVC MODE(QRMTWSC) RMTNETID(SNUSNU)` completed successfully and
immediately led to the source controller exchange. A QA-only Reply-PSID trial
with FID2 OAF `01` received negative sense `10030001` from V5R4. The
original zero-address form received a positive SNA response, so the OAF
trial was removed. The host auto-created `QNXDEV` at `16:06:09`, the same
second as the Reply-PSID acknowledgement and a direct FID2 ACTLU. `QNXDEV`
is a `3287` remote printer at local address `01` under APPC controller
`LLCPRT`; the trace does not distinguish whether the NMVT or ACTLU response
caused its creation, and its relationship to the pending 5494 printer remains
unproven. This guest also reported that
`QNXDEV` was not responding normally, with ACTLU response code `00000000`.
That message and the address-56 exchange need investigation before counting
any printer activation.

A firmware-derived LU7 follow-up was then tested on LLC with both router and
QA debug traces. `VG0F` emits a controller `D823/02` notice after the first
fragment of the host's 792-byte address-56 structured field. `VG03` copies
the eight-byte `00 00 88 00 05 D8 22 10` template after the complete
three-fragment chain. With these two replies, V5R4 sent a further short
`D822/02` structured field; the same `D822/10` response advanced it to an
inner address-56 LU7 `UNBIND`. The QA probe answered that `UNBIND`, and
V5R4 positively acknowledged each new outbound record. `SNUPRT01` is still
`VARY ON PENDING`, and no address-01 LU4 BIND or SCS followed. This closes
the observed address-56 exchange without establishing printer readiness.
An additional QA trial placed the Reply-PSID directly on the established
controller-session FID2 address pair `(1,2)` with TH byte `2E`. IBM i
immediately sent `UNBIND FE` with sense `20020000` (chain error); the trial
was removed. The earlier zero-address NMVT remains the only form the guest
has positively acknowledged, and that acknowledgement has not activated the
configured printer.

The next LLC trace completed the firmware-derived address-56 LU7 exchange,
including its final DACTLU, and sent a zero-address unsolicited Reply-PSID.
IBM i positively acknowledged it, then requested Product Set ID with `8090`
inside a controller `D824` record on SS-PU address `00`. The request contained
subvectors `02 83` (node and attached devices) and `03 85 01` (unsolicited
criteria), with procedure ID `0001`. The QA probe positively answered that
inner request. A Reply-PSID sent inside `D824` caused `UNBIND FE` and sense
`20020000`. Sending it as a separate FID2 management PIU instead received a
positive SNA response.

VG15's request handler builds the controller PSID before walking attached
devices. The QA probe now follows that order: a firmware-shaped controller
record with `5494` identity and procedure ID `0001`, then an address-01
`3812` record. Both separate FID2 PIUs received positive responses from the
V5R4 guest over LLC. The controller and printer VPD values in this probe are
synthetic lab values; the controller's runtime identity and the printer's
twinax VPD have not been captured. `SNUPRT01` remained `VARY ON PENDING`, and
no address-01 BIND or SCS followed. The positive SNA responses establish
syntactic acceptance by the host communications stack, not activation by the
remote-workstation-controller application.

A control run omitted the unsolicited power-on report. IBM i still sent the
same `8090` request after the address-56 LU7 exchange, so that request is a
controller-setup step rather than proof that the earlier power-on report was
delivered to the printer application. Another run sent the unsolicited report
after both solicited replies. The probe allocated distinct FID2 sequence
numbers `0001`, `0002`, and `0003` to the node reply, device reply, and
power-on report; IBM i positively acknowledged all three. `SNUPRT01` still
remained pending. Its writer reported that the device was not powered on or
varied on. The next protocol question is how the host correlates the accepted
NMVT with the remote 5494 controller and address-01 device.

A further firmware comparison found that the controller Reply-PSID builder
copies fixed `03 20` bytes into its node status subfield. The QA record was
corrected and again received a positive SNA response, without activating
`SNUPRT01`. A separate controller-session `D824` power-on trial then failed
with `UNBIND FE` and sense `20020000` even after using the 5494-originated
transmit sequence `0002`. That sense denotes a chaining sequence error. The
[5494 Functions Reference](https://ardent-tool.com/5494/SC30-3533-04_5494_Remote_Control_Unit_Functions_Ref_Rel_3_1_1995.pdf)
describes workstation notification and SSCP-PU management traffic as carried
on the LU 6.2 controller session. Thus the positive replies to standalone
NMVTs do not establish that the closed controller application saw a
power-on event. The actual controller-session envelope remains the acceptance
gate.

### Live V5R4 native LLC probe, 2026-11-03

The isolated V5R4 guest at MAC `02:04:ac:05:45:04` connected over 802.3
LLC2 through the Rust router on `sol10` to the QA concentrator. The guest
identified itself as `SOLNET.PRTGUEST` with LU `SOLNET.S1054504`. The
concentrator's QA responder completed the guest-originated SNASVCMG BIND,
default-mode CNOS, BIS, and UNBIND on this native circuit. This verifies
the native transport and management path; it has not carried a printer job.

In the same trace, immediately after BIS and before the management UNBIND,
the guest sent a second BIND with FID2 addresses `(2,2)`, PLU
`SOLNET.S1054504`, SLU `SNUSNU.PRINTER`, and a blank mode. This was the
separate user connection requested by `VFYAPPCCNN`, not a `QRMTWSC`
controller BIND. The QA printer probe did not answer that user BIND; it
must not be counted as evidence that the printer controller session advanced.

A subsequent concentrator-originated source-management BIND reached the
guest, but was rejected before QRMTWSC CNOS. FID2 address pair `(2,1)` and
`(2,3)` returned `80040000` (unknown or missing SLU name); `(2,2)` returned
`08090000` (mode inconsistency), including with PLU `SNUSNU.PRINTER` and
SLU `SOLNET.S1054504`. The equal address pair is valid as a wire shape:
the guest itself sent a BIND using `(2,2)`. These responses do not establish
that the guest accepted the source session or printer service. The next
native gate is finding the correct source-session activation.

The candidate direct NMVT path received a positive SNA response on LLC. A QA-only short hardware PSID
with FID2 addresses `00/00`, RH `0B 80 00`, and address-01 status
`09 82 04 10 00 01 03 20 01` received a positive IBM i response:

```text
2C FF 00 00 00 01  8B 80 00  41 03 8D
```

IBM i subsequently sent `2F 00 01 00 00 00 6B 80 00 0D 01 01`, a direct
FID2 ACTLU. Its FID2 address byte `01` identifies the outer LU session, not
twinax printer address 01. A 5494 workstation address appears in the inner
FID3 LSID (`41` for the address-01 SS-LU session), which this PIU lacks. The
QA probe returned `0D 01 01 00 84 00 00 00`, but that response cannot be
counted as printer activation. This is a real guest response to a constructed
probe record, not a captured physical 5494.
The `3812` VPD fields and address-list prefix in the probe were chosen for
the lab and remain unverified against hardware. The configured remote
workstation controller `SNUPRT` and device `SNUPRT01` still report
`VARY ON PENDING`; no inner FID3 address-01 ACTLU, LU4 BIND, or SCS print
data has followed in the recorded trials. The guest rejected a
shared-session QRMTWSC Attach with `80050000` after its default
management session ended, so the source CNOS/session association remains
the next blocker.

After correcting `SNUPRT` to `RMTLOCNAME(SVC)`, the QA concentrator also
advertised a controller LU `SNUSNU.SVC` alongside `SNUSNU.PRINTER`. The
guest's LLC management BIND then named `SNUSNU.SVC`; its CNOS completed,
and IBM i positively acknowledged the address-01 NMVT on this circuit.
`SNUPRT` remained pending. The source controller BIND is still missing on
LLC, so neither the remote workstation controller nor the printer became
active.

Two further QA-only source CNOS timing probes were removed after capture.
Sending the QRMTWSC Attach immediately after the guest's SNASVCMG BIND, or
on receipt of its BIS before answering BIS, caused a host UNBIND of type
`FE` with sense `20030000` (bracket state error). Sending it after BIS
completion yielded `80050000` because the session had ended. These traces
rule out reusing the guest's default-management bracket in those states;
they do not identify the separate source-session activation sequence.

An outbound native source-BIND probe with the captured `6B 80 00` request
RH was sent first immediately after XID and then only after answering the
host's `ACTLU`. With FID2 addresses `(2,1)`, IBM i returned `80040000`
in both orders. Using the advertised `SNUSNU.PRINTER` and
`SOLNET.S1054504` LU names after `ACTLU` also returned `80040000`.
A separate probe sent a source BIND with addresses `(2,2)` while the
guest-originated management session was still active, just after the
default-mode CNOS reply; IBM i returned `08090000`. These probes were
run with both QA and router debug logging, then removed from the source.
The rejection therefore persists beyond the request RH, those names,
and those three timing points. The source-session address and activation
state still need a real 5494 trace or a stronger firmware reconstruction.

The 5494 BIND builder at VG10 image `0x6185` copies a TH template whose
DAF/OAF bytes are zero and a sequence from the runtime session record at
`+0x2e`. The common send routine fills addressing from the resolved
session descriptor. The firmware therefore does not supply a constant
DAF/OAF pair for a native source BIND. Re-varying `SNUPRT` with the LLC
route online produced no controller PIU by itself; a later `VFYAPPCCNN`
sent only a blank-mode user BIND. This is consistent with management
state surviving that QA restart, so further trials need controlled
fresh guest/session state and the descriptor mapping.

### Live V5R4 AnyNet controller trace, 2026-11-03

An isolated V5R4 clone at `10.99.6.2` accepted `QRMTWSC` source CNOS
(57 sessions, one source winner, 56 target winners), the 5494 controller
BIND, and the `30F0F6F6` controller Attach with the firmware-derived PIP.
The initial `08640000` FMH-7 termination followed an earlier failed
`SNUPRT` controller state: guest message `CPF9360` reported that later
connection attempts were rejected because the controller was not valid.
Varying `SNUPRT` off and on cleared that state.

With the controller active, the host sent a private `D822` record, then a
`D824` GDS carrying an inner FID3 ACTLU:

The captured `D822` is a controller clock update. In `VG0F.BIN`, image
`0x1D2A` recognizes GDS key `D822` with subtype zero and calls `0x1F37`;
that routine reads six EBCDIC digits at record offsets `0x46` and `0x4C`
and invokes BIOS clock interrupts `1A/05` and `1A/03`. In this run those
fields decode to `261103` and `153227`, matching the guest date and time.
This record supplies no printer address, so the probe must continue looking
for the address-01 announcement after the clock update.

```text
00 0C D8 24 3D 78 6B 80 00 0D 01 01
```

The QA probe answered that ACTLU and the guest advanced to an inner LU 7
BIND at FID3 address `38` (LSID `F8`):

```text
00 23 D8 24 3D F8 6B 80 00 31 00 07 07 B0 B0 10 81 ...
```

The probe echoed this BIND as a positive inner response. The guest then
sent `00 10 D8 24 3C F8 03 90 20 04 F3 00 05 D8 20 02`.
An AnyNet rerun with verbose router and QA logging matched the QA ACTLU
response to the router's WebSocket receive event and to the complete TCP62
normal record accepted by the socket:

```text
QA PIU:     2e00010200020391200011d8243d78eb80000d01010084000000
TCP62:      0000001b0000020390200011d8243d78eb80000d01010084000000
```

The guest's following LU 7 BIND confirms it processed that response. The
router also logs each complete TCP62 record at the socket boundary when
`transport_ip_sna=debug` is enabled.
These are observed guest bytes. The probe responses are constructed, not
captured from a real 5494. Station `38` is not the configured printer at
address `01`, and its LU type is 7 rather than 4. The controller remains
`VARY ON PENDING`; the guest has queued spool files but has not sent an
address-01 printer BIND or SCS data. No spool has reached the concentrator.

A QA-only trial answered the next address-56 LU7 FMD (`03 90 20`) with an
unsolicited positive inner response. The guest then sent a TCP62 expedited
SIGNAL `C9 00 01 00 01` and a negative inner response with sense `10030000`
to that positive response. The `03 90 20` request is exception-response
form, so the trial response was removed. This trial did reveal a generic
router gap: the AnyNet converter rejected all TCP62 expedited records and
closed the circuit. The converter now restores the FID2 expedited bit,
forwards the SIGNAL to the concentrator, and sends the five-byte TCP62 ACK.
Verbose router and QA traces confirm the exact SIGNAL arrived at QA. This
does not make the address-56 device exchange or printer session complete.

With `SNUPRT` corrected to remote location `SVC`, an outbound AnyNet
controller circuit sourced from the distinct LU route `SNUSNU.SVC`
again completed source CNOS, the controller BIND, and the `30F0F6F6`
Attach. The guest still emitted the address-56 LU7 exchange. Sending the
same direct address-01 NMVT PIU on that bound TCP62 controller association
caused the router to reject it as `native PIU session address mismatch`;
the guest did not receive it. AnyNet therefore needs a separate
management-services path for the NMVT, or evidence of the correct MPTN
envelope, rather than inserting it into the controller LU6.2 session.

The next protocol gate is activating the 5494 controller session and
observing the host's printer-session BIND and private `D824` records. The current
AnyNet reverse gateway completes and releases its separate SNASVCMG
management association before the controller session, so it cannot yet carry
that NMVT. A lab-only attempt to send the PSID as a TCP62 normal record on
this association after CNOS/BIS received no IBM i response and did not change
the subsequent controller exchange; that experiment was removed from the
router source. The native LLC path is verified for XID3, SNASVCMG, and the
direct NMVT, as described above.

In a later AnyNet run, the guest sent a WSF `D8 20 02` request inside the
address-56 LU7 `D824` device GDS. A QA-only probe, gated by
`SNUSNU_PRINTER_PROBE_LU7_QUERY=1`, returned the 26-byte `VG03.BIN` Query
reply template (file offset `0x183A0`). Bytes 20–21 of that template are
normally patched from the controller's runtime capabilities; the probe
used the disk defaults and does not establish a real device's values.
The guest then sent `D8 21 10`. QA returned `VG03`'s eight-byte reply
template (file offset `0x183C2`), after which the guest sent another LU7
WSF beginning `04 F3 03 18 D8 22 02`. The meaning and complete chain of
that last WSF remain to be established.

The same verbose run exposed and verified a router expedited-response fix.
The guest sent TCP62 expedited SIGNAL `C9 00 01 00 01`; the router forwarded
the complete FID2 PIU `2F00020180004B8000C900010001` to QA. QA returned
positive response `2F0001028000CB8000` over the WebSocket circuit. The
router logged that PIU on receipt, wrote TCP62 record
`0000000A018000CB8000` to the guest socket, and received its five-byte
expedited ACK `0000000503`. These adjacent logs prove the QA response was
relayed to the guest, while the ACK only establishes TCP62 delivery. No
address-01 LU4 BIND or SCS spool data followed in this run. The QA reply
logic remains experimental and disabled without the environment flag.

A contemporaneous guest status check showed `ANYSVC` and its APPC device
`SVC00` active, with `QRMTWSC` marked `ACTIVE/TARGET`. `DSPMODD QRMTWSC`
showed the IBM-recommended 57 sessions, 57 conversations, and 56 locally
controlled sessions. Yet `WRKCFGSTS` still showed `SNUPRT` and `SNUPRT01`
as `VARY ON PENDING`. The mode's capacity and the AnyNet controller
association are therefore present; the address-01 device announcement and
its follow-on LU4 session remain the live acceptance gate. IBM's
[5494 configuration instructions](https://www.ibm.com/support/pages/configuring-5494-remote-control-units)
also distinguish the APPC controller description from the remote workstation
controller description and specify those QRMTWSC limits.

A simultaneous-media probe kept the AnyNet controller circuit open and
started a second QA listener plus LLC router on `sol10`, intending to send
the address-01 NMVT over LLC. The LLC router published its managed MAC, but
the guest's `LLCPRT` APPC controller was varied off. `VRYCFG` to vary it on
returned `Controller LLCPRT Vary Configuration failed`; no LLC XID or NMVT
followed. The second QA/router pair was stopped, leaving the AnyNet circuit
untouched. This trial establishes no cross-media correlation and gives no
evidence that the guest accepted simultaneous paths to `SNUSNU.SVC`.

In a later native LLC run with `LLCPRT` active, a guest-initiated
`VFYAPPCCNN` management exchange negotiated `QRMTWSC` with 57 sessions,
56 source winners, and one target winner. The guest accepted the probe's
direct address-01 NMVT Reply PSID. After the management UNBIND, the QA
probe sent a 5494-style controller BIND on FID2 address pair `(2,2)`.
Verbose traces show the identical 108-byte BIND leaving QA, arriving at
the router over WebSocket, and leaving `sol10` as an LLC I-frame. The guest
acknowledged the frame and returned negative BIND sense `08090000` (mode
inconsistency). The router received that 14-byte response on `sol10` and
forwarded it to QA. This verifies both directions of the LLC relay, but
the guest-initiated CNOS did not establish a usable 5494 source-winner
controller session on that address pair. The next trial must establish the
5494-originated source CNOS or derive the actual source BIND session
addresses from the host's session descriptor; changing the BIND address
pair alone has no supporting evidence.

A QA-only outbound LLC trial then prepared a 5494 source CNOS request
(`QRMTWSC`, 57 sessions, one source winner, 56 target winners) and used
the guest's management LU `SOLNET.S1054504` in the preceding source
SNASVCMG BIND. The guest replied to that BIND on `(2,1)` with negative
sense `80040000` before any CNOS was sent. The earlier source BIND using
the guest CP name `SOLNET.PRTGUEST` received the same sense. Both tests
followed XID3/link readiness after varying `LLCPRT` on, with the guest's
ACTLU following the rejected BIND. The source-CNOS option is gated by
`SNUSNU_PRINTER_PROBE_SOURCE_QRMTWSC=1`; it makes the intended mode limits
explicit once a source management session can be activated. The successful
AnyNet source CNOS uses a separate router-to-guest management path.

The guest has two LLC APPC devices attached to `LLCPRT`: `PRINTER00`
identifies `SNUSNU.PRINTER`, while `SVC` identifies `SNUSNU.SVC`. The first
mode-status check examined `PRINTER00` and showed only `SNASVCMG`; it was
not evidence about the `SVC` route. With `SVC` varied on, an explicit
`STRMOD` for remote location `SVC`, remote network `SNUSNU`, device `SVC`,
and mode `QRMTWSC` completed successfully. `DSPMODSTS` then showed device
`SVC` ACTIVE, mode `QRMTWSC` Started, and negotiated limits of 57 total,
56 locally controlled, and one remotely controlled session. The LLC QA
trace contains the matching guest management BIND and CNOS. A separate
QA flag, `SNUSNU_PRINTER_PROBE_PASSIVE_QRMTWSC=1`, accepts that CNOS
without injecting a controller BIND.

Repeating the post-UNBIND `(2,2)` controller BIND in this confirmed `SVC`
mode state changed the negative sense to `80040000` (unknown or missing
SLU name under IBM's Type 2.1 ASM rules). This does not establish that the
FID2 destination address was wrong. The 5494 source
SNASVCMG/CNOS session must be
activated separately; a successful target-side CNOS does not by itself
allocate its FID2 address. The probe has still received no LU4 BIND or SCS.

The [IBM Type 2.1 format and protocol reference](https://bitsavers.org/pdf/ibm/sna/SC30-3422-0_SNA_Format_and_Protocol_Reference_Manual_-_Architecture_Logic_for_Type_2.1_Nodes_198612.pdf)
specifies first 5494 source-assigned LFSID `0200`; the BIND-direction TH uses
DAF `00` and OAF `02`. After sending that address pair, QA still received
`80040000`. A firmware disassembly check at VG10 image `0x64B3..0x64C2`
shows why the original 27-byte variable boundary was correct: VG10 copies
28 template bytes, then overwrites the last template byte with the PLU name
length at RU offset 27. A trial that incorrectly inserted a 28th fixed wire
byte returned `08350027`, IBM's invalid BIND parameter at offset `0x27`.
That trial was reverted. The QA source BIND now uses the observed 5494
`D0 B3` fixed profile and shorter firmware-shaped user data, but a fresh
live response is still required. The LLC router's verbose trace confirms
the earlier trial PIU and guest response traversed both directions.

On 2026-11-03, changing the QA XID3 role to secondary resolved the source
management BIND rejection. Through LLC, V5R4 positively answered the
firmware-shaped source BIND, accepted source CNOS for QRMTWSC (57 total,
one source winner, 56 target winners), completed the UNBIND handshake, and
accepted the subsequent controller BIND and QND5MAIN Attach with the
`30F0F6F6` TPN and `04 D4 07 30` PIP subvector. IBM i then sent its
controller clock `D822` and a `D824` ACTLU and BIND for address 56, LU7.
The QA probe answered ACTLU and BIND; the guest followed with a LU7 query.
The address-01 NMVT Reply PSID was positively acknowledged both before and
after controller Attach, but `SNUPRT` and its configured 3812-1 device
`SNUPRT01` remained VARY ON PENDING. No address-01 LU4 BIND or SCS has
yet arrived. The next diagnostic step is to complete the address-56 LU7
query and SIGNAL exchanges, then check whether IBM i activates the printer.
These observations come from `/tmp/snusnu-printer-qa-secondary-3.log` and
`/tmp/snusnu-printer-qa-secondary-4.log`, with matching router debug logs.

The [TCP62 transport draft](https://datatracker.ietf.org/doc/html/draft-ietf-tn3270e-tcp62-00.txt)
specifies LU 6.2 application conversion, whereas IBM's
[management-services guide](https://public.dhe.ibm.com/software/network/commserver/publications/cslin_64/czx41100.pdf)
places NMVT on the PU–SSCP management session. The router's current TCP62
controller association is an LU 6.2 session, and its normal-record decoder
reconstructs that association's FID2 addresses. Reusing it for the
address-01 NMVT would lose the direct management-session addressing. The
AnyNet acceptance path therefore needs an identified management transport
or a captured OEM controller exchange; the existing LU 6.2 record converter
does not establish either one. This is a transport finding, not proof that
IBM i cannot support an AnyNet printer.

An independent vendor's [I-O print-server guide](https://products.iocorp.com/ftp/Host_Print/Manuals/Print%20Servers%20User%27s%20Guide.pdf)
documents an AnyNet printer configuration that creates a 5494 remote
controller and printer device on IBM i. This is evidence that an AnyNet
acceptance path exists in shipped equipment; the guide does not publish
the network-management wire format or a reusable trace. Its firmware
download instructions refer to the former `ftp.iocorp.com` archive, but
that archive was not reachable in this investigation.

The publicly archived [5494 Release 3.2 base diskette files](https://www.ardent-tool.com/5494/Files.html)
provide a direct source for the missing controller sender code. In
`5494_Base.zip`, `VG*.BIN` contains 16-bit x86 code. `VG1C.BIN` is the only
module with the EBCDIC `QRMTWSC` constant (`D8 D9 D4 E3 E6 E2 C3` at file
offset `0x2032`), near its `5494CONFDEFHOST` configuration strings. The
EBCDIC `SNASVCMG` constant appears in `VG10.BIN` at offset `0x7236`.
`VG10.BIN` also contains the fixed controller BIND prefix
`6B 80 00 31 00 13 07 B0 B0 D0 B3 00 00 86 86 80 00 06 02` at offset
`0x7244`. This independently supports the fixed portion built by the Go
candidate; it does not reveal the dynamically generated names or PCID.
At `VG10.BIN` offset `0x928A`, a basic-conversation FMH-5 work area has binary
TPN `30F0F5F1` and the PIP-present flag set. The firmware copies
`30F0F6F6` from `5494CONF.DAT` over that TPN at runtime for the controller
Attach. VG0F constructs the 18-byte allocation/PIP area as
`00 12 12 F5 00 0E 12 E2 03 20 01 xx 38 04 04 D4 07 30`.
`VG0F` reads `xx` from offset `+8` of the shared far pointer `1000:C000`
(image `0x1BDB`). `VG1C` initializes that same pointer's `+8` to zero at
image `0x1751`, so zero is the firmware's initial value. A later runtime
writer could still change it; the final transmitted work area needs capture.
Another local constant contains `30F0F6F3`; the later live device-session
trial and VG10 parser trace below identify it as an inbound device Attach TP.
`DUMP5494.DAT` file begins with `CC` filler and is not a useful trace. These
observations do not establish a successful 5494 conversation.

The firmware's `VG15.BIN` constructs an NMVT Reply PSID (`41 03 8D` request,
`00 90` major-vector key) with address-01 power-on bytes
`09 82 04 10 00 01 03 20 01`. Its product subvector starts `19 10` and
copies machine type, model, plant and serial from runtime twinax VPD. The
[research report](https://github.com/friedkiwi/syspass_research/blob/master/docs/sources/ibm-5494-lu62-lu4-printer-wire-protocol.md)
traces `VG15` building the NMVT and handing it to resident service `0x13`.
VG15 does not add a private LU 6.2 GDS. It prepends a 12-byte FID2
TH/RH/NMVT header, but the resident service's final wire framing has not
been recovered. IBM's 5494 Functions Reference says workstation notification
reaches the host on the controller session, so a direct NMVT probe's positive
SNA response cannot, by itself, prove that the controller application saw the
device announcement.
RH0 is `0B`; RH1/RH2 and FID2 addressing come from runtime session state.
VG15 marks the device ready after a resident-service transmit completion.
The real 5494's runtime header bytes and any host application response beyond
the SNA response still need a live trace.
The configured `3812` machine type would be `F3 F8 F1 F2` in EBCDIC, but that
value was not observed in a populated firmware VPD table.
IBM SNA Formats defines this Reply-PSID's `0A 04 01 00 00 00 00 00 00 01`
Address List as one single local address: format `00`, five reserved zero
bytes, then address `01`. The six zero bytes in QA's record are therefore
architected for that address format, not a missing MAC or CP identifier.

The November 3 LLC probe used the firmware-derived 5494 controller XID and
sent a constructed address-01 Reply PSID after the controller Attach. With
both router and concentrator QA debug enabled, the same 75-byte PIU appears
as QA WebSocket output, router WebSocket input, and an LLC information frame
sent to IBM i. IBM i returned `8B 80 00 41 03 8D`, which the router relayed
back to QA. This is a positive SNA response to the NMVT; it does not prove
that IBM i accepted the printer VPD or associated `SNUPRT01` with the
controller. `SNUPRT` and `SNUPRT01` remained `VARY ON PENDING`.

IBM i then completed an address-56 LU7 ACTLU and BIND, followed by `D820/02`
query and `D821/10` station-state exchanges. QA's candidate replies received
positive SNA responses. IBM i next sent an inner LU7 `D822/02` record, for
which the probe has no handler; it later sent an expedited SIGNAL. No
address-01 LU4 BIND or SCS data followed. The 5494 firmware contains `D822`
handling in `VG03.BIN`, so the next probe must derive this exchange from the
firmware rather than treat the positive SNA responses as device readiness.

One disposable probe sent `00 05 D8 23 02` on the controller session after
the NMVT response. IBM i subsequently sent UNBIND with sense `20020000`
(chain error). The probe was removed. `VG0F.BIN` runtime `0x1537` constructs
that GDS only for a station record whose state byte at offset `+3` is `01`;
the `0x044F` event path invokes it when station state reaches `07`. It cannot
be sent opportunistically on the controller session. Neither this trial nor
the address-56 dialogue has activated the configured printer.

A later isolated probe waited for the first station-56 LU7 `D822/02` FMD
fragment before sending `D823/02`. IBM i acknowledged it and transmitted
two more `D824` fragments. The three inner RUs were 50, 503 and 241 bytes:
the first two bytes are `04 F3` (Write Structured Field), followed by exactly
`0x0318` (792) structured-field bytes. Their inner RH chain flags were first
`02`, middle `00`, and last `01`; the last fragment carried CD. This proves
that a `D824` record is one PIU, not necessarily one complete application
request. A second `D823/02` after the final fragment also received a positive
SNA response, but no address-01 LU4 printer session followed. The 5494's
correct station-56 completion behavior remains to be established.

VG0F's `D823/02` builder at image `0x1537` (file `0x1953`) first checks a
per-station record's state byte `+3` for `01`; only that branch allocates a
five-byte `00 05 D8 23 02` record (instructions `0x15C2..0x15D2`). Its
`D824` receive path at image `0x2AF9` checks the GDS length and subtype
before dispatch. The QA trial did not establish that station 56 was in that
state when either reply was sent. Positive SNA acknowledgements to those
replies therefore do not validate the timing or the application exchange.
The next wire trial should derive the station state transition and send one
reply at the firmware-defined point.

An isolated LLC trial sent only the first-fragment `D823/02` on the controller
session, with the corrected date, zero procedure ID, and address-01 NMVT sent
after Attach. IBM i still delivered all three address-56 fragments and an
expedited SIGNAL. QA answered the SIGNAL; no address-01 BIND followed, and
`SNUPRT` and `SNUPRT01` stayed `VARY ON PENDING`. This rules out the second
`D823/02` as the sole cause of the stalled printer activation, but does not
establish that the first notice was correctly timed. The verbose evidence is
in `/tmp/snusnu-printer-qa-first-notice.log` and
`/tmp/snusnu-printer-router-first-notice.log` on the test host.

The three station-56 LU7 fragments reassemble to 794 bytes: a `04 F3`
Write Structured Field command followed by a 792-byte structured field.
Its EBCDIC entries repeatedly name `3486` and `3487` display models and
`AJLPY...` objects. This is display-side setup on address 56; it does not
show that the address-01 3812 printer has started, though the exchange may
still gate controller readiness. The final fragment's
inner RH is `01 90 20`. The IBM 5494 Functions Reference RH table defines
`90` on a request as exception response, so a positive inner SNA response
is not requested. A disposable QA trial attempted to prepare one; the
library rejected it and the trial reset its circuit. That trial did not
test printer activation. The next printer probe should establish both
the controller exchange completion and the NMVT/VPD to remote-device
transition.

A fresh LLC trial kept the controller job alive and deferred the corrected
address-01 NMVT until after the final address-56 WSF fragment and the
second `D823/02` response. QA sent `2C 00 ... 41 03 8D` with zero procedure
ID and a current binary timestamp at 20:41:32; the router relayed IBM i's
positive `8B 80 00 41 03 8D` response to QA. `SNUPRT` and `SNUPRT01`
remained `VARY ON PENDING`, and no address-01 BIND followed. This rules out
the immediate-after-Attach timing of the earlier corrected NMVT as the sole
cause. In a preceding live trial, `WRKACTJOB` showed the controller's
`QUSER/SVC` job active, its call stack was `QND5MAIN` under `QWTPIPPP`, and
its job log said it was running for `SNUPRT` without an error. The delayed
trial again showed a new `QUSER/SVC` job in the same call stack. These
observations establish that the Attach starts the IBM i controller TP, but
not why its address-01 device state remains pending. The verbose trial logs
are `/tmp/snusnu-printer-qa-late-nmvt-corrected.log` and
`/tmp/snusnu-printer-router-late-nmvt-corrected.log`.

A later LLC trial corrected the experimental Reply-PSID FID2 TH byte 1
from `FF` to `00`, matching the reserved byte in the 5494 reference and
firmware. The verbose router log shows the corrected `2C 00 ... 41 03 8D`
PIU crossing the LLC link and IBM i returning `8B 80 00 41 03 8D` through
the router to QA. `SNUPRT` and `SNUPRT01` still showed `VARY ON PENDING`;
there was no address-01 BIND. This response proves SNA receipt, not
workstation activation.

IBM [SNA Formats](https://www.bitsavers.org/pdf/ibm/sna/GA27-3136-8_SNA_Formats_Jun87.pdf)
requires the procedure related ID in an unsolicited NMVT
to be zero. The QA probe previously sent `0001`, despite its unsolicited
flag, and the Go PSID encoder rejected zero. A subsequent LLC trial sent
`2C 00 ... 41 03 8D 00 00 00 00 10 ...`; IBM i returned a positive
NMVT response, but SNUPRT and SNUPRT01 remained pending and no address-01
BIND followed. The library now requires zero for its unsolicited form.

The 5494 firmware also converts BIOS BCD clock fields to binary before
placing them in the Reply-PSID Date/Time subvector. QA's fixed year `26`
was encoded as hex `26`, or binary 38, and its fixed time was stale. QA now
uses the process's current local date and time as binary fields. A live LLC
trial with this date, zero PRID, and TH byte 1 zero received the same positive
SNA response, but still produced no address-01 BIND or SCS data.

The guest also sends controller-conversation `D8 22 00` immediately after
Attach (the late-NMVT trial received an `00 52 D8 22 00 ...` GDS). VG0F's
receive handler at image `0x1D1D` checks that subtype, updates local
controller state through `0x294D`, and invokes the station path at `0x900`.
For the clock-bearing form, `0x1F37` sets the BIOS date and time. This path
does not construct an immediate controller-conversation reply to `D8 22 00`.
QA's lack of such a reply is therefore not, by itself, an identified missing
packet. The V5R4 `QUSER/SVC` job log after the positive NMVT response still
says only that `QND5MAIN` is running for `SNUPRT`, without an error message.

The V5R4 guest's `DSPDEVD SNUPRT01` confirms a 3812 model 1 printer at
location address `01` under `SNUPRT`; `DSPCTLD SNUPRT` confirms a 5494 remote
controller for `SNUSNU.SVC`. IBM's [5494 configuration guide](https://www.ibm.com/support/pages/configuring-5494-remote-control-units)
says the controller model field is for reference only, so its displayed model
1 does not explain the failure despite the probe's XID3 product model 002.
The latest QSYSOPR controller-failure message was sent at 19:59:09, before
the corrected 20:01 NMVT trial. The existing `SNUPRT01 not available` writer
message was sent at 13:12:38; neither is evidence of a new rejection of the
corrected NMVT. Both controller and printer remain `VARY ON PENDING`.

The six zero Address List bytes in the QA Reply PSID also match the VG15
short-product firmware template at raw-image offset `0x1407`. In the power-on
builder (`0x5C0..0x833`), the only write to the ten-byte Address List after
copying that template is at output offset `+0x12`, where the final linear
workstation address is set to `01`. This rules out those six zero bytes as an
identified deviation from this firmware branch. It does not establish that
the host's positive SNA response delivered the report to the closed 5494
controller application: the [5494 Functions Reference](https://bitsavers.org/pdf/ibm/5494/SC30-3533-04_5494_Remote_Control_Unit_Functions_Reference_Rel_3.1_1995.pdf)
describes workstation notification as travelling on the controller session.

After the 20:41 corrected NMVT trial, varying `SNUPRT01` off and back on did
not cause another address-01 session. `WRKCFGSTS CFGTYPE(*DEV)
CFGD(SNUPRT01)` reported "Powered off or not yet available". The verbose
router and QA logs show no new SNA information following that vary-on; the
existing LLC traffic was supervisory keepalives.

The V4R4 host-side `QND5MAIN` analysis found an Attach PIP parser at native
offset `0xCC14`. It walks length-prefixed subvectors and recognizes a
four-byte `04 D4 07 30` subvector identifying the 5494 controller family.
The [research report](https://github.com/friedkiwi/syspass_research/blob/master/docs/sources/ibm-5494-lu62-lu4-printer-wire-protocol.md)
also gives V5R4 `STRCMNTRC` commands for full LLC and AnyNet captures. This
subvector is part of Attach PIP; treating it as the printer address or the
power-on record would be unsupported.

1. Capture the actual V5R4 `QRMTWSC` control and printer sessions against a
   compatible 5494 or APPC printer peer. The firmware establishes the NMVT
   Reply PSID payload and its inner FID2 PIU. Resident service `13` owns the
   physical send path; its outer framing, dynamic TH/RH fields, IBM i's
   application acceptance, and correlation with the parallel printer session
   still need a trace.
2. Generalize the router's service-directed BIND admission and both transport
   adapters for the printer's session profile. The concentrator local service
   registry can now open an outbound circuit from its own LU, but the router's
   HPR attachment still rejects unsolicited opens. Verify the guest no longer
   stays `VARY ON PENDING`.
3. Add a reusable Go printer conversation in `sna`, then an embedded
   concentrator adapter that stamps the authenticated owner and source CP/LU,
   persists the raw stream, and acknowledges only durably accepted data.
   The library already has the Reply PSID FID2 encoder and an LU4 actor for
   ACTLU, printer BIND and durably accepted FMD chains. The private outer
   device-session record and a reliable spool completion signal remain open.

The QA-only address-01 handler now uses that LU4 actor, assembles FID3 print
chains inside `D824`, syncs their SCS bytes to a private partial spool, and
publishes an owner-scoped job before answering a completed chain with CD.
Exception-response chains are accepted without an unnecessary positive inner
response. CD is a candidate job boundary for this probe, not a verified
separator between two consecutive IBM i spool files. No address-01 chain has
arrived from the guest yet; the live acceptance result above is unchanged.

The rebuilt QA and verbose LLC router were exercised again on 3 November at
21:38 CET. IBM i reopened circuit
`08788555-a367-4e27-a328-29b44a3056f0`; QA reached controller management
phase 6 and marked its experimental NMVT sent. The guest's `WRKCFGSTS` still
showed `SNUPRT` and `SNUPRT01` as `VARY ON PENDING`, and `WRKDEV` described
`SNUPRT01` as "Powered off or not yet available". Replying `R` to the pending
`CPA3387` printer-writer inquiry produced no address-01 PIU or print row; the
new QA database contained zero print jobs. The most recent `CPI5935` controller
failure message was stamped 21:34:12, before this fresh circuit. This run
checks the new binary and the writer retry, but still does not demonstrate a
printer session.
4. Print from the guest through AnyNet and LLC separately, capturing each
   router-to-concentrator circuit and confirming the received spool and both
   renderings. Passing APING or `VFYAPPCCNN` alone is insufficient.

### 3 November relay and recovery check

The verbose 20:37 CET LLC run proves that QA's 75-byte NMVT PIU crossed the
router: `/tmp/snusnu-printer-qa-jobwatch.log` records the send on circuit
`99e70429-3427-43a6-a5c7-6f847f953e59`; the matching router log records the
same bytes received over WebSocket and then sent as an LLC Ethernet frame.
The guest's 12-byte positive `8B 80 00 41 03 8D` PIU traveled back through the
router to QA. This proves delivery and response routing for that NMVT; it does
not prove that IBM i accepted the proposed printer identity.

An isolated trial changed only the Attach allocation byte after `03 20 01`
from `00` to `01` with `SNUSNU_PRINTER_PROBE_PIP_BYTE=1`. The first fresh circuit
reached XID and outer ACTLU, but no controller BIND or Attach followed. Guest
controller `LLCPRT` later entered `FAILED` state, so this trial did not test the
new PIP value. Further firmware inspection found that `VG0F` reads this byte
from shared memory `1000:C000+8`, which `VG1C` initializes to `00`. The `01`
in the disk configuration file is a different field; a later runtime change
to shared memory has not been excluded. The next trial should use the observed
`00` initialization. The probe also ignored the guest's `DACTLU` during the reset;
it now returns the architected positive DACTLU RU `0E`. The Go pre-commit gate
passed for that fix. After a clean guest IPL, the controller did not auto-vary
on, leaving the PIP trial pending an authorized guest sign-on and vary-on.

For the AnyNet leg, an existing LU6.2 TCP association cannot carry a separate
SSCP-PU PIU by changing its FID2 addresses. The
[IBM AnyNet guide](https://publibz.boulder.ibm.com/epubs/pdf/f1ap6000.pdf)
describes dependent-LU management as encapsulated SSCP-PU and SSCP-LU flows
over dedicated `CPSVRMGR` sessions. Whether the 5494-style Reply PSID in this
IBM i scenario uses that path still needs a guest capture; the current router
rejects the direct NMVT on the unrelated LU6.2 association.

### 4 November V5R4 guest and PSID checks

The V5R4 test system is running inthe local lab directory. Its console uses the credentials
provided with the test system; no external credential is needed. The guest
has `LLCPRT`, `SNUPRT`, and a 3812 model 1 printer `SNUPRT01` at location
address `01`. A three-page spool is queued for that printer. The QA and router
were both run with verbose SNA logging for the LLC trials. Their logs confirm
that controller BIND, Attach `30 F0 F6 F6`, LU7 traffic, and the host's
encapsulated `8090` Request PSID crossed the router in both directions.

The QA answered the request and sent firmware-shaped node and address-01
Reply PSIDs on the direct FID2 management path. IBM i returned positive
`8B 80 00 41 03 8D` responses for both. It also positively answered an
unsolicited direct address-01 PSID after the solicited responses. `SNUPRT`
became `ACTIVE`, but `SNUPRT01` stayed `VARY ON PENDING`; starting its writer
produced the inquiry "Device SNUPRT01 not available." No address-01 LU4
session or SCS print data reached QA. A positive NMVT response therefore
establishes SNA-level receipt, not printer activation by QND5MAIN.

A separate QA probe wrapped the power-on PSID as an inner SSCP-PU FID3 PIU in
controller `D824`. The first attempt reused source sequence `0002` after
source traffic through `000C`. The corrected attempt used `000D`; IBM i still
sent UNBIND FE with sense `20020000`. The controller wrapper is not yet
verified from firmware or capture, so this negative result does not identify
the required power-on notification. The next protocol task is to trace the
VG15 service-13 send boundary and the host's controller application receive
path, then validate the candidate against this guest before starting the
AnyNet spool run.

The next LLC trial used TH byte `2E` for controller-originated direct NMVT,
matching VG15's direction-bit patch, rather than the earlier `2C`. IBM i
returned `2C ... 8B 80 00 41 03 8D` positive responses to the node,
address-01, and subsequent unsolicited address-01 PSIDs. The remote printer
still remained `VARY ON PENDING`. `DSPJOBLOG JOB(SVC)` showed QND5MAIN
running for `SNUPRT` without a diagnostic message. This rules out the
direction bit alone as the missing activation step.

The firmware's VG15 builder emits a complete FID2 NMVT PIU, and the 5494
XID3 advertises no separate SSCP-PU session. A further QA-only trial kept
that FID2 PIU intact inside controller `D824` instead of converting it to
FID3. The guest still sent UNBIND FE with sense `20020000` immediately after
the `00 4F D8 24 2E ... 41 03 8D` record. [IBM's SNA sense table](https://public.dhe.ibm.com/ps/products/db2/info/vr6/htm/db2ap/db2ap12.htm)
defines `20020000` as a chaining sequence error, which prevents delivery to
the intended component. The result excludes this QA record as a working
controller notification, but it does not resolve whether the real firmware
uses a different GDS wrapper or a different controller conversation state.

Two more QA-only controller-session trials used the host's encapsulated
`8090` Request PSID as the trigger. First, the QA sent a positive inner
`41 03 8D` response with outer RH `03 91 00`, then an address-01 Reply PSID
with outer RH `03 91 20`. The guest again sent UNBIND FE, sense `20020000`.
Next, the QA tried a single outer FMD chain: first RH `02 91 00`, final RH
`01 91 20`, with the two controller `D824` records sent consecutively. Both
records crossed the LLC router to IBM i, but the guest did not open an
address-01 device session. It retransmitted its controller Request PSID and
later the controller BIND; `SNUPRT01` remained `VARY ON PENDING`. The chain
trial does not establish whether the missing requirement is a different
controller application record, a different response envelope, or another
session-state rule. The QA flags are `SNUSNU_PRINTER_PROBE_KEEP_PSID_DIRECTION`
and `SNUSNU_PRINTER_PROBE_CHAIN_PSID`, respectively; neither is enabled in
normal concentrator operation.

An additional trial removed the outer pacing-indicator bit from both QA
controller records (`03 90 20`). Without that bit IBM i did not send the
`83 01 00` pacing grant, so the QA had to send the Reply PSID immediately.
The guest then sent UNBIND FE with sense `20020000`. This establishes that
waiting for a grant without requesting one stalls the probe, and that
removing the pacing bit alone does not make the nested Reply PSID valid.

Verbose traffic also exposed a separate QA sequence gap: IBM i sent a long
workstation request in two PIUs, sequences `0007` and `0008`, while the QA
copied `0008` into its next outgoing PIU and skipped outgoing `0007`.
With `SNUSNU_PRINTER_PROBE_TRACK_SOURCE_SEQUENCE=1`, the QA now counts its
own controller-session requests independently. The observed outgoing stream
ran consecutively from `0001` through `000C`; the positive inner PSID
response used `000B`, and the address-01 Reply PSID used `000C`. Both
crossed the verbose LLC router. IBM i still returned UNBIND FE with sense
`20020000`, and the printer did not become active. This eliminates that
sequence gap as the sole cause of the rejected controller record. The flag
is QA-only and off by default.

A direct-NMVT controller-session trial then sent the firmware-shaped node
Reply PSID as a complete FID2 PIU with DAF/OAF `01/02` and the independently
counted controller sequence `000C`. IBM i immediately returned UNBIND FE,
sense `20020000`, before the attached-device PSID could be sent. The same
node format on the `00/00` management path had previously received a positive
SNA response. Thus the controller LU6.2 session does not accept a bare NMVT
PIU in this state. The QA flag `SNUSNU_PRINTER_PROBE_PSID_DIRECT_CONTROLLER`
reproduces this trial; it is off by default. The outstanding protocol question
is the controller-session notification that makes IBM i initiate the separate
address-01 device session. The 5494 manual describes that notification but
does not publish its application record.

The next direct-NMVT trial used the host-activated SS-LU address pair: IBM i
sent ACTLU from `01/00`, so QA sent the node Reply PSID from `00/01` with
host-initiated TH `2C` and source sequence `0001`. IBM i returned a negative
response with sense `10030001`, echoing `41 03 8D`. IBM's
[SNA Management Services Reference](https://bitsavers.trailing-edge.com/pdf/ibm/sna/SC30-3346-2_SNA_Management_Services_Reference_198906.pdf)
defines this exact sense for an NMVT sent to a PU half-session that does not
support NMVTs. The PSID therefore cannot be sent on this SS-LU pair; the
previous positive replies at `00/00` belong to the separate management path.
This further narrows the missing step to the controller application state or
an as-yet-unidentified device notification, not an arbitrary FID2 address
substitution. `SNUSNU_PRINTER_PROBE_PSID_SS_LU=1` reproduces the test and is
off by default.

The final LLC comparison in this series combined both corrections: a
continuous outgoing controller sequence (`000B`, `000C`) and no pacing
indicator (`03 90 20`) on the positive inner-PSID response and following
`D824` Reply PSID. IBM i still sent UNBIND FE with `20020000`. Thus neither
the old sequence gap nor the pacing-indicator bit explains the rejected
nested record, individually or together. The [SNA Management Services
Reference](https://bitsavers.trailing-edge.com/pdf/ibm/sna/SC30-3346-2_SNA_Management_Services_Reference_198906.pdf)
also confirms that Query Product Set ID and Reply Product Set ID are separate
NMVT requests, each with its own SNA response; the inner positive response
must not be filled with product data as a substitute for the Reply PSID.

An IBM [Communications Server for AIX trace](https://ps-2.kev009.com/rs6000/redbook-cd/sg245215.pdf)
shows a conventional Reply PSID on FID2 address pair `00/00`: the host answers
`8B 80 00 41 03 8D` and then sends ACTLU for the announced dependent LU.
That confirms that our `00/00` positive response is the right kind of SNA
acknowledgment, but IBM i in the 5494 lab did not follow it with address-01
ACTLU. The missing condition is specific to the 5494 controller/device
association; an SNA-level PSID acknowledgment alone does not establish it.

### V5R4 host program extracted from the running guest

The lab guest is self-contained; no further credential or external system is
required to inspect its IBM i controller program. At the signed-in QSECOFR
console, these commands saved the exact V5R4 `QND5MAIN` object:

```text
CRTSAVF FILE(QGPL/QND5SAV)
SAVOBJ OBJ(QND5MAIN) LIB(QSYS) DEV(*SAVF) SAVF(QGPL/QND5SAV)
```

The guest FTP service then exported the save file in binary mode from
`/QSYS.LIB/QGPL.LIB/QND5SAV.FILE`. The resulting 137 KiB IBM OS/400 save file
is at `transfer/QND5MAIN.SAVF` inside the local, untracked lab directory.
`syspass_research/tools/savfx.py extract` parsed it into three program
segments. The object identifies itself as native PowerPC AS code created for
V5R4M0. Its EBCDIC traceback data maps `INVEVENT` to native offset `0x9420`,
`PSIDVPD` to `0xAB2C`, and `WSCINFO` to `0xF850`. Those are V5R4 object
offsets, distinct from the V4R4 offsets in the research report. The procedure
table exposes only one native PEP, so the current `pgmdec.py --code` helper
does not automatically emit the internal code span; the span from `0x1690`
through `0x1139F` is present in the first extracted segment and can be
disassembled directly.

This extraction removes the missing-host-object obstacle to further static
analysis. It does not yet identify the private controller record or activate
`SNUPRT01`; the last observed IBM i status is still *VARY ON PENDING* and no
spool has reached the concentrator. The next analysis target is the
`QND5MAIN` input handling that follows its Attach PIP parser, correlated with
the firmware's `VG02` and `VG15` device-state paths.

### Isolating the second controller PSID record

The V5R4 guest's `QND5ITRM`, `QND5CDIS`, and `QND5VRYO` programs were also
saved and extracted with `QND5MAIN` into the local lab's `QND5ALL.SAVF`.
The firmware's short address-01 PSID template at `VG15` image offset `0x1407`
contains six zero bytes in the SNA Address List. Its builder patches only
the final linear address byte at offset `+0x12`; those six zero bytes are
therefore firmware-defined for this branch, not unresolved runtime data.
`VG15:0x10E9` obtains a BCD clock value through BIOS interrupt `1A` and
converts each date/time component to a binary number before transmission.
The QA's zero address prefix and binary date/time components match those
firmware operations.

A QA-only `SNUSNU_PRINTER_PROBE_PSID_ACK_ONLY=1` run sent the positive inner
response to IBM i's controller `D824` Request PSID, with outgoing controller
sequence `000C`, and withheld the subsequent Reply PSID. The verbose LLC
router relayed that response. IBM i did not send the immediate `UNBIND FE`
with sense `20020000` seen in the prior combined runs; the circuit remained
up for more than 40 seconds, awaiting further traffic. This establishes that
the first response is accepted at the controller-session level.

A second QA-only run, `SNUSNU_PRINTER_PROBE_PSID_NODE_NESTED=1`, sent the same
positive response followed by the firmware-shaped **node** Reply PSID as a
`D824`-encapsulated FID3 NMVT. IBM i immediately returned `UNBIND FE` with
the same `20020000` sense. The earlier combined run did the same with an
attached-printer Reply PSID. The fault is thus associated with the second
controller `D824` record or its session sequencing, not the printer-specific
status and VPD fields. Neither QA flag is used in normal concentrator mode.
The next wire experiment should use the firmware's service-13 routing for
the Reply PSID, not another invented `D824` payload.

### Direct Reply PSID and controller sequence, 4 November

The Release 3.2 5494 firmware routes VG15's completed Reply PSID through
resident service 13 (VG10). VG10's event-4B handler at raw image offsets
`0x1F9B..0x1FD3` accepts it only after its Request PSID state reaches 5,
changes the event to D9, and dispatches to service 14 for the physical
address-0 session. VG14 then enters its fragment sender. These static paths
support a separate management transmission, but do not establish every
lower-link envelope byte.

With `SNUSNU_PRINTER_PROBE_TRACK_SOURCE_SEQUENCE=1`, QA replied to IBM i's
encapsulated Request PSID using the next controller-session sequence. A direct
FID2 printer Reply PSID then received positive `8B 80 00 41 03 8D` from IBM i.
No address-01 ACTLU followed. The next LLC run corrected a QA-only branch
that skipped the node record when pacing-indicator suppression was enabled.
QA sent the node Reply PSID first, received positive `8B 80 00 41 03 8D`,
then sent the address-01 3812 Reply PSID and received the same positive
response. The verbose router log shows the guest request, QA responses, and
both host acknowledgements crossing the LLC circuit. `SNUPRT` is ACTIVE but
`SNUPRT01` remains VARY ON PENDING, and no LU4/SCS print data was received.
The two positive NMVT responses therefore do not yet prove device activation.

The VG15 node-PSID builder at raw offsets `0x4F2..0x5BF` copies 22 plus 29
bytes into a buffer, sets the retained body length to `0x2C` (44), and
subtracts seven from the major-vector length. The old QA fixture transmitted
all 51 template bytes with major-vector length `0x2E` (46), including the
trailing `07 42 EF 00 00 00 00` that VG15 omits. A first correction sent only
the 44 retained bytes with major-vector length `0x27` (39). In fresh verbose
LLC runs, IBM i positively acknowledged that node record, the address-01
printer PSID, and an optional later unsolicited address-01 power-on PSID.
`SNUPRT` became ACTIVE while `SNUPRT01` remained VARY ON PENDING.

The first correction was incomplete: VG15's date helper at `0x10E9..0x120C`
appends `0A 01 08 10` plus six binary date/time bytes at body offset 44,
then increases the body length and major-vector length by ten. The complete
node PSID has a 54-byte body and major-vector length `0x31` (49). The QA
fixture now encodes that complete form. In the next fresh LLC exchange, the
verbose router relayed the complete node PSID, solicited address-01 printer
PSID, and later unsolicited power-on PSID. IBM i returned positive
`8B 80 00 41 03 8D` to all three, but `SNUPRT01` remained VARY ON PENDING.
The former node-template length error is therefore not the remaining device
activation gate. The printer record uses VG15's short hardware-product branch:
its builder shortens the initial major vector by 25 bytes, then appends the
same ten-byte timestamp, yielding major-vector length `0x3A` (58), matching
the QA record. Whether a 3812 sets the firmware's runtime short-branch flag
still requires device VPD evidence.

### Independent Axis 5470e firmware comparison

The [Axis 5470e firmware 6.30](https://ftp.axis.com/pub/axis/software/prt_srv/5470e/6_30/5470_630.bin)
provides an independent implementation of 5494-compatible SNA printing. The
downloaded file has SHA-256
`39400ba9e43c3acb2991a02aa4460c43c3d079b0ebc805f36ebe101fe4a665a0`.
Its zlib stream begins at file offset `0x6CB7A`; decompression yields a
2,234,490-byte CRIS image loaded at `0x40000000`. These are static firmware
observations, not captured traffic. The image and a locally built CRIS
`objdump` are in the untracked lab directory under `firmware/`.

The image contains separate debug strings for the 5494 controller session,
controller PIUs, the LU 6.2 NWS session, and the LU 4 printer. At decompressed
offsets `0x220F88` and `0x220FC4`, it contains node and attached-printer
Reply-PSID templates beginning `3C 00 0B 80 00 41 03 8D`. Thus Axis builds
these as FID3 PIUs on SS-PU address zero. The attached-printer template also
contains the device status `09 82 04 10 00 00 03 20 01`, with port/station
still to be patched at runtime. It does **not** contain a fixed 3812 product
type; that comes from runtime printer configuration.

The Axis node-template builder is at CRIS address `0x40119D5C`, and the
attached-printer builder starts at `0x40119DAC`. Dispatcher `0x4011A0EA`
chooses between them. Callers at `0x40113BBE` and `0x40114FEE` recognize a
Request-PSID and submit the constructed response through `0x40110970`.
That common sender has a conditional FID3 encapsulation branch at
`0x40110A10..0x40110AB0`: when its runtime mode flag is set and the FID3
address is zero, it copies the FID3 PIU into a GDS with key `D8 24`. The
branch establishes a real controller-session wrapper in a compatible product,
but the conditions that set the mode flag and the exact outer LU 6.2 RH,
sequence, and session addresses still need to be traced. The earlier QA
`D824` PSID trials ended in `UNBIND FE`; this static evidence does not make
those trials successful.

The Axis templates differ from the IBM Release 3.2 5494 node and printer
templates in length and fields. They are useful for isolating the framing
and session-state error, but should not be substituted wholesale for IBM
printer VPD. The next check is the runtime flag at Axis address `0x40258584`
and the FID3 wrapper's outer send path, correlated with the V5R4 host's
`QND5MAIN` controller-session receive path.

### Fresh guest retry with the complete nested node record

After an orderly guest restart, V5R4 activated the LLC circuit but did not
start its LU 6.2 management BIND after ACTLU. A QA-only
`SNUSNU_PRINTER_PROBE_SOURCE_AFTER_ACTLU=1` branch now initiates source CNOS
immediately after answering ACTLU. In the local trial, this restored the full
source CNOS, controller BIND, Attach, and host `D824` Request-PSID exchange.
The verbose router log shows the ACTLU response sent to the guest and its LLC
receive acknowledgment; the QA log is `qa-source-after-actlu.log` in the
untracked lab directory.

QA then returned the positive inner Request-PSID response followed by the
**complete** 54-byte IBM 5494 node Reply-PSID in `D824`, with consecutive
controller source sequences `000C` and `000D`:

```text
response: 2e000102000c 039020 000cd824 3c00 8b8000 41038d
node:     2e000102000d 039020 0042d824 3c00 0b8000 41038d ...
```

V5R4 again sent `UNBIND FE` with sense `20020000` immediately after the
second record. The corrected node length therefore does not fix the nested
controller path. This is a negative wire result; the address-01 printer
remains pending and no spool arrived. The remaining comparison is the Axis
sender's outer RH/bracket state and session selection, which are still
runtime-derived.

The next QA-only trial corrected the **outer FMD chain** as well: the positive
inner Request-PSID response used RH `02 91 00` (first in chain), and the
complete 54-byte node Reply-PSID used RH `01 91 20` (last in chain). The
guest did not UNBIND. Instead, it returned an inner positive response inside
`D824`:

```text
host: 2e000201000d 039020 000cd824 3c00 8b8000 41038d
```

This is the first observed V5R4 acceptance of the complete node PSID on the
controller LU 6.2 session. The result supports outer FMD chain framing as
the cause of the prior `20020000` error: two standalone outer FMD requests
were not the conversation sequence the host accepted. The verbose LLC router
recorded the two QA requests and host response in both directions.

After that positive response, QA sent the address-01 printer power-on PSID
as another `D824` FID3 record. V5R4 returned the same inner positive
`8B 80 00 41 03 8D` for it. `WRKCFGSTS` still showed `SNUPRT` ACTIVE and
`SNUPRT01` VARY ON PENDING; no address-01 ACTLU, LU4 BIND, or SCS data
followed. The positive replies prove acceptance at the SNA PIU level, but
the printer is not yet associated with the controller application. The logs
are `qa-node54-chain.log`, `qa-node54-printer-after-ack.log`, and matching
verbose router logs in the local lab directory. The remaining wire target
is the controller application's device-available notification or its state
transition, not the node PSID framing.

### Solicited printer PSID and parallel device session, 4 November

The unsolicited address-01 Reply PSID above carried procedure ID zero. A
QA-only trial instead retained the host Request-PSID procedure ID in the
printer Reply PSID. IBM i positively answered the nested NMVT and then sent
a separate host-initiated `QRMTWSC` LU 6.2 BIND (`TH 2D 00 01 02`). The
previous unsolicited trial had not produced this BIND. This establishes
that the solicited device record is needed for this V5R4 bring-up.

The first candidate BIND response had a mode subfield length of nine for
the seven-character `QRMTWSC` name. IBM i rejected it with `0835001C`.
Correcting that length moved the rejection to `08350018`, where the response
still offered the request's `94 43` capability bytes. A response using
`90 23` in those two fields was accepted: IBM i immediately sent a normal
flow FMH-5 Attach to architecture TP `30 F0 F6 F3`, with PIP data ending in
device address `01`. The accepted response is implemented in
`sna/lu62/printer_bind.go`, with a captured-request regression test.

VG10's Attach parser at image offsets `0x8A1A..0x8A7C` directly compares
the incoming length-prefixed TPN against an eleven-byte entry containing
`04 30 F0 F6 F3` at image `0x8E0A`. This resolves the earlier uncertainty
about the nearby constant: it is a recognized inbound device Attach target.
The parser selects its session type `02`; the device application behavior
after that match still needs tracing.

The QA endpoint granted pacing with `83 01 00`. A separate trial also sent
a zero-length FMD request with change direction, `03 90 20`. The verbose LLC
router recorded both packets and the guest acknowledged them at LLC2. In
both trials IBM i sent no further device-session PIU during the observation
period. `WRKCFGSTS` showed `SNUPRT01` as powered off or not yet available.
The next required exchange is the 5494 device application's response after
the host's `30 F0 F6 F3` Attach; the LU4 ACTLU/BIND and SCS print data have
not yet arrived. The local trace files are `qa-device-bind3.log`,
`qa-device-attach.log`, `qa-device-turn.log`, and matching verbose router
logs in the disposable lab directory.

### Device Attach result and address-01 ACTLU

The 5494 firmware's inbound `30F0F6F3` handler is at VG0F image
`0x1FEF..0x21C0`, reached from VG10's `C0` event. It checks the Attach
PIP `12F5/12E2` envelope and address byte, associates the LU 6.2 session
with that station, and calls VG0F `0x22ED` for its result. The latter
constructs `00 06 D8 22` followed by a two-byte status. The healthy path
leaves the status zero, so the resulting six-byte RU is
`00 06 D8 22 00 00`. VG10's `B2` handler at `0x494D` submits it on the
device session.

Sending that firmware-derived `D822` result after the pacing grant changed
the live guest behavior: IBM i sent an encapsulated address-01 ACTLU,
`00 0C D8 24 3D 41 6B 80 00 0D 01 01`. The QA printer device returned
the defined ACTLU response. Its first outer reply mistakenly retained the
controller session's ODAI (`2E`) and IBM i rejected it with `80050000`.
The QA reply now preserves the incoming device-session TH class (`2C`)
while reversing DAF/OAF. This correction awaits a clean rerun; no LU4 BIND
or SCS print data has yet been observed. The wire evidence is in
`qa-device-d822.log` and `router-llc-device-d822.log` in the local lab.

### Host-created printer and writer result

The clean LLC rerun used the existing V5R4 guest, the verbose Rust router,
and `concentrator-qa -printer-probe -sna-debug`. The probe sent the
firmware-derived Reply-PSID with address-01 status
`09 82 04 10 00 01 03 20 01` and 3812 model-001 VPD. After removing the
manually defined `SNUPRT01`, IBM i automatically created `SVCPRT01` under
`SNUPRT`. `DSPDEVD` showed `Automatically created YES`, class `*RMT`, type
`3812`, model `1`, and local address `01`. `WRKCFGSTS` showed `SVCPRT01`
varied on. This establishes that the guest accepted the synthetic device
identity and associated it with the remote workstation controller.

The guest job selected `QUSRSYS/SVCPRT01` as its output queue and created a
fresh three-page `QPDSPLIB` spool with `DSPLIB LIB(QGPL) OUTPUT(*PRINT)`.
`STRPRTWTR DEV(SVCPRT01)` started writer job
`002809/QSPLJOB/SVCPRT01`. After the form-load inquiry was answered `G`,
the writer logged that it could not allocate `QPSPLPRT` for `SVCPRT01`, then
posted `CPA3387` (device not available). The same verbose trace contains the
host's device-session Attach to TP `30F0F6F3`, the probe's `D822` success
reply, and the host's inner address-01 ACTLU
`00 0C D8 24 3D 41 6B 80 00 0D 01 01`. The probe replied
`00 11 D8 24 3D 41 EB 80 00 0D 01 01 00 84 00 00 00`; the host returned
an outer pacing acknowledgement `83 01 00`. No inner LU4 BIND or SCS
arrived before the writer's later SIGNAL `C9 00 01 00 01` and `CPA3387`.

The evidence is `qa-autocreate.log`, `router-autocreate.log`, and
`boot-noqnx.log` in the disposable lab directory. The wire circuit is
`3adc54dd-0791-48a4-bcbd-4e32e8aa7687`. The remaining gate is after the
available-printer ACTLU response; the host's pacing acknowledgement alone
does not prove it accepted that response as printer-ready.

At 00:29, `WRKCFGSTS CFGTYPE(*CTL) CFGD(SNUPRT)` showed the controller
`ACTIVE` and `SVCPRT01 ACTIVE/WRITER`. The operator replied `R` to the
writer's first `CPA3387` inquiry. The writer retried, but posted a second
`CPA3387` at 00:31:52; `WRKWTR` still showed `Waiting on message: Y`.
Neither the retry nor the intervening period produced another printer PIU in
the verbose QA log. The host's message says the device is not powered on,
varied on, or free for the writer; the status display rules out a simple
vary-on omission but does not identify which internal availability check
failed.
The writer job log identifies the preceding allocation failure as `CPF4128`
for `QSYS/QPSPLPRT` and device `SVCPRT01`. Its extended text lists a device
already in use, a device not varied on, or no APPC sessions as possible causes;
it does not select one cause for this job.
`DSPMODD QRMTWSC` showed the IBM-supplied limits of 57 sessions and 56
locally controlled sessions. The live `LLCPRT/SVC` mode status showed only
two sessions and two conversations: one host-initiated device session and
one controller-initiated session. Its negotiated limits were 57 total,
56 local, and one remote. This rules out exhaustion of the configured APPC
session limit in this trial; the printer-availability state remains the
unresolved cause of the writer failure.
`WRKOBJLCK OBJ(QSYS/SVCPRT01) OBJTYPE(*DEVD)` showed a single `*EXCLRD`
lock, held by writer job `002809/QSPLJOB/SVCPRT01`. No competing job held
a lock on this device at the time of inspection. The guest diagnostics thus
leave a device-readiness/correlation failure as the strongest remaining
explanation, without identifying its exact protocol exchange.

### Power-on notification after printer ACTLU

A further clean LLC run used the automatically created `SVCPRT01` and sent a
second, unsolicited address-01 Reply-PSID immediately after the host paced the
available-printer ACTLU response. The host acknowledged that notification with
`8B 80 00 41 03 8D`. Writer job `002822/QSPLJOB/SVCPRT01` started at
08:43:04 and the form-load inquiry was answered `G`. At 08:45:27 the host sent
SIGNAL `C9 00 01 00 01`, and `QSYSOPR` posted `CPA3387` again. No inner LU4
BIND or SCS data arrived. The verbose traces are `qa-postactlu.log` and
`router-postactlu.log` in the disposable lab directory; the circuit is
`a5e87ace-cc28-49e2-9145-033831d50ecd`.

This rules out a missing repeat of the architected power-on PSID at the ACTLU
boundary. The 5494 reference says that a device-on notification also flows on
the controller conversation. The static firmware evidence currently identifies
the NMVT sender but has not established that private conversation record or its
correlation to the host's device session. The next investigation should focus
on that state transition and the writer's device allocation failure.

### Paced ACTLU reaches the LU4 printer BIND

On 2026-11-05, the QA responder began returning the outer pacing grant
`83 01 00` for each paced `D824` request before sending the encapsulated
response. A clean LLC run then reached the first observed address-01 printer
BIND from the V5R4 writer:

```text
3D C1 6B 80 00
31 00 07 07 B0 B0 10 81 00 07 B7 B7 00 00 04 C0
00 00 00 00 00 00 00 00 00 00
```

The outer request used `03 91 20`, GDS `D824`, and an LU6.2 pacing bit.
The router's verbose LLC trace confirms that both the grant and the
encapsulated response reached the guest; its LLC receive number advanced
across both frames. The host sent the next outer pacing response.

Three response variants were tried against a queued three-page `QPDSPLIB`
spool on automatically created `SVCPRT01` (3812 model 1, address 01):

| Trial | Primary FM byte | Code selection | Maximum RU | Result |
| --- | --- | --- | --- | --- |
| `qa-pacing-bind.log` | `B0` | `00` | 512 | UNBIND `32 06` |
| `qa-pacing-bind-delayed.log` | `F0` | `80` | 512 | UNBIND `32 06` |
| `qa-pacing-bind-1024.log` | `F0` | `80` | 1024 | UNBIND `32 06` |
| `qa-pacing-bind-echo.log` | `B0` | `00` | 1024 | UNBIND `32 06` |

In each case the host sent UNBIND roughly three seconds after the BIND
response. The QA responder now acknowledges that UNBIND. IBM's 5494 reference
defines reason `06` as invalid session parameters, but these traces do not
identify whether the rejected field is within the inner BIND response or the
surrounding LU6.2 conversation. No SCS data arrived, so the print acceptance
goal remains open. All logs are in the disposable V5R4 lab directory.

### V5R4 accepted B7/B7 and sent SCS; paused checkpoint

The guest writer job log reported `CPF4533` with device response code `6826`.
The guest's `DSPMSGD RANGE(CPF4533) DETAIL(*FULL)` defines `6826` as
"Bind failure." A clean LLC trial then echoed the host's BIND request,
including `B7 B7` (1408-byte RU values), with no normalizations. That trial
passed BIND and the guest sent an SCS print stream. The first large `D824`
record was 1408 bytes, exceeding the old 1024-byte Go parser bound. The
published 5494 reference permits at most 1024 bytes in its printer BIND
response, so this V5R4 observation differs from that documented limit. The
working choice is grounded in this guest's observed behavior, not a claim
about every 5494 implementation.

The reusable printer parser now admits a 1532-byte inner PIU within the
1536-byte outer LU6.2 RU. The probe grants pacing for each host `D824`
record, including partial FID3 chains. With those changes, the host sent
three large fragments before ending an outer LU6.2 turn while the inner
FID3 chain was still marked middle. A `D823/02` continuation request at
that boundary was acknowledged and the host sent four more large fragments.
A second `D823/02` was also acknowledged, but no more data arrived during
the observation period. The writer showed `Writing: Y`, `Waiting on message:
N`; no completed print job or PDF existed at pause. The decisive verbose
traces are `qa-bind-chain-continue.log` and `router-bind-chain-continue.log`
in the local lab. The LLC circuit ID is
`79c7e61b-27cc-46c9-a14a-d57d531e0d16`.

The lab was paused at 09:53:56 local time and checkpointed outside Git.
The lab's disks, QA database, compiled QA probe, router config, and
verbose logs remain in the local lab directory.
The QA and router processes were stopped after the snapshot. The local lab
`RESUME.md` records the exact restart commands and current blocker. The
remaining acceptance work is completing the IBM i spool over LLC, verifying
its UI preview and PDF, then repeating the end-to-end spool over AnyNet.

### LLC acceptance and the production service, 30 November

With the B7/B7 BIND echo, outer pacing grants, owed inner IPRs and the
`D823/02` continuation at an outer change-direction, V5R4 delivered complete
spool files over native LLC. The run in `qa-1130-ipr.log` (circuit
`f7497a29-c078-4f6b-8c4b-fa5851501090`) received three files totalling 11202
bytes (`live-2026-11-30-three-files.scs`). The next run, `qa-1130.log`
(circuit `4b786115-415f-4184-b16d-7eda54ad94c8`), ended each job at
`printer.EndsPrintFile` and stored three separate jobs: `DSPLIBL` (571
bytes, one page), `DSPLIB` (9879 bytes, three pages) and `DSPOBJD` (635
bytes, one page). Each file is framed as two only-in-chain definite-response
setup chains, a body chain whose paced first element owes an inner IPR at
the outer turn (a SIGNAL `C9 0001 0001` follows that first element), and a
closing last-in-chain definite-response record. When the writer ended, the
host sent an inner LU 4 `UNBIND 32 01` and then `DACTLU`.

A further run without the independent FID2 NMVT and without the direct
ACTLU reply still printed (`qa-no-nmvt.log`, one 571-byte file). Every PIU
in that exchange belongs to an LU 6.2 session (`SNASVCMG` on 00/02 and
`QRMTWSC` on 01/02), so the same exchange can later run over a carrier that
conveys only session traffic, such as AnyNet.

The accepted exchange now runs in the production concentrator. The
transport-independent state machine is `sna/services/printer/rws`; its tests
replay the captured host records from all three runs
(`sna/services/printer/rws/testdata`) and require every controller PIU to
match the capture byte for byte, sequence numbers included:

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
continuation that acknowledges it; the file is committed with `savePrintJob`
for the circuit's authenticated owner before the closing definite response.
A partial file is discarded when the circuit, the device session or the
printer's LU 4 session ends.

The QA probe's other options were experiments that this exchange does not
use: `SOURCE_AFTER_ACTLU`, `DIRECT_ACTLU_REPLY` and `PSID_NODE` were enabled
in the successful runs but never exercised, and
`NMVT_AFTER_CONTROLLER_POWER_ACK` (the independent NMVT) proved unnecessary.
The rest (`BIND_AFTER_ACTLU`, `SOURCE_UNQUALIFIED`, `PASSIVE_SOURCE_BIND`,
`NMVT`, `NMVT_AFTER_ATTACH`, `NMVT_AFTER_LU7`, `PSID_DIRECT`,
`PSID_DIRECT_CONTROLLER`, `PSID_SS_LU`, `PSID_FID2_NESTED`,
`PSID_POWER_NESTED`, `PSID_POWER_AFTER_REPLY`, `PSID_ACK_ONLY`,
`KEEP_PSID_DIRECTION`, `NO_PACING_INDICATOR`, `PIP_BYTE`,
`DEVICE_RETURN_TURN` and `DEVICE_RETURN_TURN_RQE`) were off. The probe
remains available for experiments with `-printer-probe`.

`ENDMOD` of `QRMTWSC` makes IBM i send a CNOS reset (all limits zero,
drain bytes `02 10`), captured on circuit
`404663a8-ff04-4e0c-9cda-dbbc5666d998`. The probe rejected it and reset the
circuit, after which IBM i reported *Mode QRMTWSC already started* until
`LLCPRT` was varied off and on. The production controller accepts the reset
with a positive reply, ends its controller session and waits for the next
`STRMOD`.

The first live production run (`qa-prod.log`, `router-prod.log`, circuit
`52c946de-d42e-473c-88f2-ebef44fcb2c1`) stored a 571-byte and a 9879-byte
file, then exposed three faults around `ENDMOD`/`STRMOD`:

- Our UNBIND carried three zero bytes before the FQPCID; IBM i's own UNBIND
  carries four. V5R4 answered every such UNBIND, including the source
  `SNASVCMG` UNBIND of all earlier successful runs, with a negative
  response, sense `10020000` (RU length error). The controller now sends
  IBM i's form and treats any response as ending the session.
- The reset arrived on a management session at addresses 02/02, because the
  device session held 01/02. IBM i kept that device session across the
  reset and, after the new controller session and PSID exchange, sent the
  next file's inner LU 4 BIND on it (sequence `0014`) without a new device
  BIND or Attach. The controller had dropped the device state at the reset
  and ignored the BIND. A CNOS reset only drains the mode, so the controller
  now keeps each session, and the device session's printer state, until that
  session is UNBINDed. An inner UNBIND or BIND also clears any inner IPR
  owed to the previous LU 4 session.
- The host's `D822` controller status record opens an outer chain whose last
  element is the Request PSID `D824`; it is now accepted without a reply
  instead of being logged as unknown.

`sna/services/printer/rws/testdata/v5r4_llc_endmod.txt` replays that run up
to the new LU 4 BIND, and a test continues it with the BIND and a further
file. A live rerun (`qa-prod2.log`) confirmed both: IBM i answered the
corrected UNBINDs positively, and after `ENDMOD`/`STRMOD` with the device
session still bound the next file was stored.

Over AnyNet, the Rust MPTN relay carries the guest's sessions to the
production controller on one native circuit. A live run
(`router-anynet3.log`, 2026-11-30T10:44:41Z) reached the inner ACTLU, but
V5R4 then asked for 1536-byte inner RUs (`C7 C7` instead of the `B7 B7` it
uses over LLC). The controller answered `B7 B7` and IBM i sent inner
`UNBIND 06`, the same failure LLC showed before the BIND was echoed. The
controller now echoes `C7 C7` and accepts inner RUs up to 1536 bytes. Such a
`D824` record is 1545 bytes, longer than one 1536-byte outer RU; as in any
LU 6.2 conversation its two-byte length covers the whole record, which
continues into the next RU of the same outer chain. The controller assembles
records across outer chain elements (and splits RUs holding several), and
the concentrator reassembles FID2 segments (TH mapping field) from the
relay's 1496-byte BTU and segments any longer reply. These paths are tested
with synthetic records and were then exercised live.

AnyNet also needed `sna/lu62` to accept BIND byte 25 without the adaptive
pacing indicator: V5R4 sets `40` there on LLC, while its AnyNet node sends
`00` in the BIND it carries over TCP62. Responses echo the request's value.

### AnyNet acceptance, 2026-11-30

With the guest's `ANYSVC` AnyNet controller (`LLCPRT` varied off), the
release router running `sna_router/examples/prtguest-anynet-relay.toml` on
`10.99.4.11` (TAP `sol10`), and the production concentrator service, IBM i
completed management, controller and device sessions and printed three
spool files: 9879 bytes/3 pages (the same `DSPLIB QGPL` listing as over
LLC), 571 bytes and 454 bytes. The trace (`router-anynet4.log`) shows the
inner LU 4 BIND echoed with `C7 C7`, and five 1545-byte records carried as
FID2 first/last segment pairs and reassembled. **The acceptance target is
reached over both LLC and AnyNet.**

### Varying the 5494 controller off and on

`VRYCFG SNUPRT *OFF` with `LLCPRT` and the mode left alone (V5R4 and V4R4
over LLC, `router-llc-final2.log` and `router-v4r4-final.log`) produced: the
writer's inner UNBIND and DACTLU, DFC `LUSTAT 0006` and then `BIS` on the
device session, and an expedited `SIGNAL C9 0001 0001` on the controller
session. The controller answered the SIGNAL but neither the BIS nor the
request for the turn, so IBM i never ended the sessions, and after
`*ON` the controller stayed *VARY ON PENDING*; `STRMOD` was a no-op.

The controller now answers a host `BIS` with its own (`4B B0 00 70`, the
form IBM i uses) on either session, and after a SIGNAL on the controller
session gives up the turn it holds with an empty change-direction request
(`03 90 20`). It tracks that turn: the host's last PSID acknowledgement
passes it to the controller. A host UNBIND of the controller session no
longer waits for `STRMOD`: while the mode stays started, the controller
re-binds the session after 5 s, doubling to 60 s, and redoes the Attach and
PIP. A negative BIND response, an FMH-7 (such as `08640000` while `SNUPRT`
is varied off) or a `D822` with a nonzero status word (VG0F image `0x1D2A`)
counts as a refusal: the controller UNBINDs and retries. A `D822` with
status zero resets the backoff. A CNOS reset still waits for `STRMOD`. The
retry is tested with the captured vary-off records and a simulated refusal;
it awaits a live rerun on both guests.

Live triage of that retry found two further constraints. IBM i drops an
idle LLC link about 30 s after its last session ends (`CRTCTLAPPC` default
`DSCTMR(170 30)`), so retry delays of 40 s and 60 s outlived the link
(circuit `1023c1df`: guest DISC 30 s after our UNBIND). And each refused
controller Attach starts a `QND5MAIN` job that polls for 5 s, sends
`CPF9357` reason 1, ends abnormally with a job log, and only then returns
`D822` status `8912` (trailer: the failing job's qualified name) followed by
FMH-7 `08640000` with RH `09 80 01` (conditional end bracket). `8908`
corresponds to `CPF9360`/`CPF9355`/`CPF9369`. An UNBIND sent on the `D822`
could cross that FMH-7.

The controller therefore keeps the controller session bound on a refusal:
it waits for the FMH-7 (at most 10 s) and retries
with a new Attach on the same session, continuing its sequence numbers. An
FMH-7 with conditional end bracket ends the conversation's bracket, not the
session, and a bound session also keeps the link from idling out. Only when
no FMH-7 arrives, or the host ends the session, does it UNBIND and re-BIND.
Delays are 5 s, 10 s, then 20 s. After 6 consecutive refusals it UNBINDs,
stops and logs the last `D822` status and job name; a new host management
BIND (`STRMOD`) or device BIND resumes it. A re-Attach on a session whose
previous conversation IBM i refused has now been observed live: see below.

### REQMS at vary-off and the new conversation at vary-on

After a clean IPL, the 2723cda build ended the writer and varied `SNUPRT`
off; the vary-off now returned promptly on both guests. The vary-on did not
bring the printer back (`qa-final5.log`, `router-llc-final5.log`,
`router-v4r4-final5.log`). On vary-off IBM i ended the printer (inner
DACTLU), sent DFC `LUSTAT 0006` with CEB and BIS on the device session,
UNBOUND it, SIGNALled for the controller-session turn and then sent, on the
controller's SS-PU address:

```text
2e000201000f 039020 0011d824 3c00 0b8000 410304 0000 0000 84
```

This is REQMS (Request Maintenance Statistics, `X'410304'`): CNM header
zero, byte 7 `84` = reset indicator and type 4 (PU-dependent data). The
5494 Functions Reference (SC30-3533, "REQMS" and "RECFMS") says the 5494
answers REQMS with RECFMS (`X'410384'`) carrying the formatted error log and
counters: the CNM header echoed, byte 7 with the solicitation bit and the
type, node identification block number `X'073'`, two reserved bytes, and
for type 4 `X'FF'` followed by only the nonzero counters and then the error
log. The controller ignored the request, and IBM i kept the controller
session bound. On vary-on it SIGNALled again and sent `LUSTAT 0006` with
RH `4B 90 01` (conditional end bracket) on the controller session, ending
the old conversation; it then waited for the 5494 to start a new one.

The controller now answers REQMS types 1 and 4 with a positive response and
a RECFMS with no counters or log entries, in one outer chain that returns
the turn. A conditional end bracket on the controller session, other than
one carried by an FMH-7, ends the controller conversation: the controller
restarts its refusal count and sends a new Attach on the still-bound
session after 5 s.

The same capture shows that after `ENDMOD` and `STRMOD`, IBM i refused each
new Attach (`D822` `8908`, FMH-7 `08640000`) and answered our positive
response to that FMH-7 with `UNBIND FE`, sense `200E0000` (response
correlation error). The controller no longer responds to that FMH-7.
`TestVaryOffREQMSAndVaryOnReattach` replays the captured V5R4 circuit
(`testdata/v5r4_llc_vary_off.txt`) through the vary-off SIGNAL and continues
with the captured REQMS and vary-on records.

