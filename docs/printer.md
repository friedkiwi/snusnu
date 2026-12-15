# Printing from IBM i

The concentrator emulates an IBM 5494 remote workstation controller with one
IBM 3812 printer. An IBM i system with a 5494 controller pointing at it can
print to that printer. Each spool file appears in the print queue of the
account that owns the router (**Prints** in the web UI, `/prints`), with a
greenbar preview and a PDF download. Print data is stored as raw SCS.

Verified with IBM i V5R4 over native LLC and over AnyNet (SNA over TCP/IP,
TCP62) on 2026-11-30. Enterprise Extender carries the controller's concurrent
sessions, relayed whole by default ([router configuration](router-config.md#sessions-to-the-concentrator-sessions)),
but has not been verified against IBM i yet.

## How it fits together

- The concentrator advertises the CP `SNUSNU.SVC` and, under it, the LU
  `SNUSNU.SVC` (the 5494 controller) and `SNUSNU.PRINTER` (an alias).
- Over LLC, your router faces the IBM i LAN and presents a managed virtual
  MAC for `SNUSNU.SVC` (see [managed virtual MACs](virtual-llc-mac.md)). The
  IBM i APPC controller dials that MAC.
- Over AnyNet, the router listens on TCP/UDP port 397 and relays each of
  IBM i's LU 6.2 sessions onto one circuit (see [AnyNet](#anynet)).
- The concentrator also accepts the carrier-neutral session profile
  (`CIRCUIT_PROFILE_SESSION_V1`, one circuit per LU session; see the
  [WebSocket protocol](websocket-protocol.md#session-circuits-to-the-printer-service)).
  Over LLC and AnyNet, a router route with `converter = "session_v1"` carries
  the printer that way (see the [LLC session
  carrier](router-config.md#llc-session-carrier-session_v1) and the [AnyNet
  session carrier](router-config.md#anynet-session-carrier-session_v1)). The
  IBM i configuration is the same. Both await a live test, so the native
  profile stays the default.
- Jobs belong to the authenticated router owner. Nothing in the print data
  selects the account. Each job shows the device name `SNUSNU.SVC/01`; the
  IBM i device description name is not sent on the wire.
- A file is stored only when IBM i closes it. If the link drops mid-file, the
  partial data is discarded, and IBM i prints the file again from the start
  once the writer restarts.

## Managing prints

- **Read and unread.** A new job is unread: bold, with an "unread" badge. The
  **Prints** menu link shows how many unread jobs you have. Opening the
  preview or downloading the PDF or raw SCS marks a job read. To change it
  yourself, select jobs and use **Mark selected read** or **Mark selected
  unread**.
- **Deleting.** **Delete…** on a job's page, **Delete selected…** on the list,
  or **Delete all read prints…** removes the jobs and their print data after
  a confirmation page. You can only delete your own jobs.
- **Retention.** Jobs are deleted automatically after a number of days. The
  concentrator sets the default (`SNUSNU_PRINT_RETENTION_DAYS`, default 30)
  and the maximum (`SNUSNU_PRINT_RETENTION_MAX_DAYS`, default 365). Users
  choose their own in **Settings → Print retention**. The **Prints** page
  states what applies ("Prints are deleted after N days" or "Prints are kept
  until you delete them").
  - `SNUSNU_PRINT_RETENTION_DAYS=-1`: no automatic purge for users who have
    not chosen a retention. Requires `SNUSNU_PRINT_RETENTION_MAX_DAYS=-1`.
  - `SNUSNU_PRINT_RETENTION_MAX_DAYS=-1`: no upper limit; users may also
    choose to keep prints until they delete them.
  - If the administrator lowers the maximum, saved choices above it,
    including "keep until deleted", are clamped to the new maximum when jobs
    are purged. The saved choice itself is not changed.

  The purge is the `purge-expired-prints` scheduled task. It runs at startup
  and hourly by default; administrators can see and run it from **Admin →
  Task scheduler**. Task settings are in the [concentrator
  README](../concentrator/README.md#print-retention).
- **Email notification.** **Settings → Print notifications → Email me when a
  new print arrives** sends an email for each stored print. It is off by
  default and goes only to a verified address. The email links to the print
  and lists its known details (title, spool file, job, source LU and gateway,
  pages, size, time received). It never contains or attaches the print. At
  most 2 emails per user are sent per minute; later prints are stored as
  usual without an email, and the skip is logged. The option is disabled when
  the concentrator has no SMTP server configured.

## Job and spool file details

The concentrator names a print and records its IBM i job and spool file from
the file separator page IBM i prints before each spool file. IBM i sends that
page as a print file of its own, immediately before the spool file. The
concentrator does not store it as a job: it attaches its details to the next
file on the same printer circuit and stores only the spool file's SCS.

- The job page shows the spool file name and number, the qualified job
  (number/user/name), the user, the job's system and the spool file's
  creation date and time (V5R1 and later print the last two), plus every
  separator line as printed.
- The list shows the spool file and job. Search matches the spool file name
  and the qualified job, for example `003207/QSECOFR`.
- A print is titled `QPRTLIBL (job 003207/QSECOFR/DSP04, file 6)`; a second
  or later copy adds `, copy 2`.

Separator pages are off unless you turn them on. Either:

- start the writer with `STRPRTWTR DEV(SVCPRT01) FILESEP(1)` and reply `G` to
  `Print 1 separator pages for writer SVCPRT01. (G C 0-9)`, or
- set `FILESEP(1)` on the printer file (`CHGPRTF` or `OVRPRTF`) and start the
  writer with its default `FILESEP(*FILE)`.

Only file separators (set on the printer file or the writer) are read. The
output queue's `JOBSEP` job separators and a device's `SEPPGM` separator
program are different pages.

- Without a separator page a print has no title. It is listed as *Untitled
  print*, and its page and the list explain how to turn separators on. The
  concentrator does not derive a title from the print contents.
- Details are dropped if another separator page arrives first (the later one
  is used), or if the circuit, device session or file ends before the next
  file is complete.
- Each separator applies to one file. When IBM i prints several copies with a
  separator before each, every copy gets its own.
- The separator is recognised by its layout (`*.label . . . : value` lines).
  It must print the English `Job name`, `User name`, `Job number` and `File
  name` lines with values, as IBM i does. A document of your own laid out the
  same way but without those lines is stored as a print.
- English labels map to the fields above. Lines with other labels are kept
  and shown as printed.
- A separator page printed entirely in another national language is not
  recognised. It is stored as a print of its own, and the spool file after it
  is untitled.
- Jobs stored before this feature have no details and are shown as untitled.

## When print storage is full

The concentrator limits the print data each account stores and keeps a
minimum of free disk space (see [Print storage
limits](../concentrator/README.md#print-storage-limits)). The **Prints** page
shows your use against the limits and says when storage is full.

The limits are checked as each part of a file arrives, before it is
acknowledged to IBM i, and again when IBM i ends the file. When a file does
not fit, the concentrator refuses that file only:

- It drops what it has received of the file and answers IBM i on the
  printer's LU 4 session with a negative response, sense `08120000`
  (*Insufficient resource*: the receiver cannot act on the request because of
  a temporary lack of resources).
- The link, the 5494 controller and the printer device stay active. The rest
  of the refused file is discarded as it arrives, and nothing of it is
  stored.
- The concentrator logs `5494 controller refused printer file` and `printer
  file refused` with the account and the limit that was reached.

Expected IBM i behaviour, following the SNA rules for a rejected chain (the
sender ends the chain with `CANCEL` and owns the recovery):

- The spool file stays on the output queue; it has not printed.
- The writer stops on an inquiry message in `QSYSOPR` (or the writer's
  message queue) reporting the device error with sense data `08120000`.
  Depending on the reply, the spool file is held or left ready to print
  again.
- Once you have deleted prints (or the administrator has freed space), reply
  to retry, or end and start the writer. IBM i sends the file again from the
  start. You do not need to vary the controller or the printer.

Retrying while storage is still full refuses the same file again. Other
accounts' files are not affected. This refusal has not yet been tried
against a live IBM i system: the exact message, and whether IBM i holds the
file or ends the writer, are still to be confirmed. Older concentrators ended
the whole printer circuit instead, as if the link had dropped.

## IBM i configuration

`SNUSVC`, `SNUPRT` and `ETHLINE` are example names (the [lab
record](printer-lab.md) calls the APPC controller `LLCPRT`). The commands
summarize values entered through the V5R4 prompts; prompt them (F4) to
confirm parameters on other releases.

### 1. Allow automatic device creation

`WRKSYSVAL QAUTOCFG` must be `1`, so that IBM i creates the printer device
itself when the controller reports it.

### 2. Create the APPC controller

This controller on the Ethernet line targets the concentrator's control
point. It is the `SNUSVC` controller from the Help page's initial setup.
`ADPTADR` is the managed virtual MAC your router presents for `SNUSNU.SVC`
(the lab used `02534EFFFFFF`):

```text
CRTCTLAPPC CTLD(SNUSVC) LINKTYPE(*LAN) SWTLINLST(ETHLINE)
           RMTNETID(SNUSNU) RMTCPNAME(SVC) ADPTADR(02534EFFFFFF)
```

An APPC device `SVC` (remote location `SVC`, remote network `SNUSNU`) must be
attached to it; IBM i normally creates it automatically. An end node with
`SNUSNU.SVC` as network node server needs no remote configuration list entry.
Otherwise, if your system uses an APPN remote configuration list, add an entry
for remote location `SVC` in network `SNUSNU` with control point `SVC`:

```text
ADDCFGLE TYPE(*APPNRMT) APPNRMTE((SVC SNUSNU *NETATR SVC SNUSNU *NONE *NO))
```

### 3. Create the 5494 controller

Its remote location is the 5494's LU, `SNUSNU.SVC`. `CMNRCYLMT(1 0)` lets
IBM i recover the controller after every interruption without asking the
operator (see [IBM i's recovery limit](#recovery-after-an-interruption)):

```text
CRTCTLRWS CTLD(SNUPRT) TYPE(5494) MODEL(1) LINKTYPE(*NONE)
          RMTLOCNAME(SVC) RMTNETID(SNUSNU) CMNRCYLMT(1 0)
```

For an existing controller:

```text
CHGCTLRWS CTLD(SNUPRT) CMNRCYLMT(1 0)
```

### 4. Vary both controllers on

```text
VRYCFG CFGOBJ(SNUSVC) CFGTYPE(*CTL) STATUS(*ON)
VRYCFG CFGOBJ(SNUPRT) CFGTYPE(*CTL) STATUS(*ON)
```

### 5. Start the mode

V5R4 does not start `QRMTWSC` toward the controller by itself on this link.
`RMTNETID` is required; without it `STRMOD` reports a route-selection error:

```text
STRMOD RMTLOCNAME(SVC) DEV(SVC) MODE(QRMTWSC) RMTNETID(SNUSNU)
```

The concentrator then brings the controller up. Within a few seconds IBM i
creates printer device `SVCPRT01` (3812 model 1, class `*RMT`, address 01)
under `SNUPRT` and varies it on. `WRKCFGSTS CFGTYPE(*CTL) CFGD(SNUPRT)` shows
the controller and `SVCPRT01` active.

### 6. Start a writer and print

```text
STRPRTWTR DEV(SVCPRT01) FORMTYPE(*ALL *NOMSG) FILESEP(1)
DSPLIB LIB(QGPL) OUTPUT(*PRINT)
```

When the writer asks `Print 1 separator pages for writer SVCPRT01. (G C 0-9)`,
reply `G`. Without `FORMTYPE(*ALL *NOMSG)` it first asks to load form type
`*STD`; reply `G` to that too. Spool files on the `SVCPRT01` output queue
then print one after another. Each becomes a separate job in **Prints**,
named from its separator page (see [Job and spool file
details](#job-and-spool-file-details)).

### Stopping

- `ENDWTR SVCPRT01` ends the writer.
- `ENDMOD RMTLOCNAME(SVC) DEV(SVC) MODE(QRMTWSC) RMTNETID(SNUSNU)` resets the
  mode. The concentrator accepts the reset, ends its controller session and
  no longer resumes the controller after an interruption. It keeps the link
  and the printer's device session, so a later `STRMOD` brings the printer
  back, and IBM i reuses the existing device session for the next file
  (verified live on V5R4, 2026-11-30).
- Varying `SNUSVC` off and on also works.

## Recovery after an interruption

A physical 5494 that loses its link starts its sessions again by itself, and
IBM i resumes printing. The concentrator's controller does the same when
IBM i's sessions reach it on session circuits (one circuit per LU session: an
automatic-mode LLC guest, the LLC or AnyNet session carrier, or Enterprise
Extender). After an interruption, printing resumes with no operator action on
IBM i; a file that was arriving is printed again from the start.

- **What is remembered.** From IBM i's `STRMOD` of `QRMTWSC` toward the
  controller, the concentrator records the controller in its database: the
  account, IBM i's LU and CP, the router it came through and when it was last
  active. The record survives a concentrator restart or deploy.
- **When it resumes.** When every session of a remembered controller is lost
  without an UNBIND (the router's connection to the concentrator dropped,
  IBM i's LLC link dropped, the router restarted), or after a concentrator
  restart:
  - The concentrator starts a new controller. It opens its SNASVCMG session
    (with the `QRMTWSC` CNOS) and then its `QRMTWSC` controller session
    toward IBM i, as a 5494 does at power on. IBM i then requests the printer
    PSID, binds the printer's device session again, and the writer
    continues.
  - Attempts follow a backoff: 5 s, then 10 s, 20 s and so on, doubling up
    to every 5 minutes. Only one attempt per controller is in flight.
  - When IBM i's LU was gone (the router disconnected, or withdrew the LU)
    and one of the account's routers advertises it again, the next attempt
    follows within a couple of seconds, spread so that many printers do not
    start at once, and at least 5 s after the previous attempt.
  - Sessions lost while IBM i's LU stays advertised (IBM i or its router
    ended them) wait for the backoff. Router publishes do not bring the
    attempt forward.
  - IBM i may bind the printer's device session again by itself before the
    attempt (its mode stays started). The attempt then opens the controller's
    sessions on that same controller, and the device session carries on.
  - An LLC router that keeps an idle guest advertised dials IBM i for the
    attempt (see [idle guests](automatic-routing.md#idle-guests-on-demand-state-and-dialling)).
  - The opens are ordinary circuits from the concentrator: account policy,
    blocks, paused or revoked routers and the per-account service circuit
    limit apply to them.
- **IBM i's recovery limit.** IBM i counts every lost controller
  conversation (a reset circuit, a router or concentrator stop) as a
  recovery of `SNUPRT`. `CRTCTLRWS` defaults to `CMNRCYLMT(2 5)`: the third
  within 5 minutes posts inquiry `CPA58D1` (*Controller failed*, reply
  C G R), and IBM i refuses the controller until it is answered. Reply `G`:
  it restarts the count. Reply `R` allows one more attempt only, so the next
  lost conversation, however long after, posts `CPA58D1` again. After two
  losses within 5 minutes the concentrator holds its attempts until those
  5 minutes have passed, and logs *lost twice within 5m0s*. The count is
  kept in memory only. With the recommended `CMNRCYLMT(1 0)` (step 3) IBM i
  never asks.
- **What stops it.** Only `ENDMOD ... MODE(QRMTWSC)` (a CNOS reset) means
  "stop": the controller is forgotten until IBM i starts it again with
  `STRMOD`. A controller not active for 7 days is forgotten too, and so are an
  account's controllers when the account is deleted.
- **When IBM i refuses it.** IBM i refuses the controller with a negative BIND
  response or a refused conversation, normally because the 5494 controller
  description `SNUPRT` is varied off. The concentrator keeps trying with the
  same backoff, up to every 5 minutes: a resumed controller gives up at the
  first refusal, one IBM i started after 6 (see
  [Troubleshooting](#troubleshooting)). Each refused attempt costs IBM i a
  `QND5MAIN` job ending in `CPF9357`, so run `ENDMOD` if the printer is to
  stay away.
  - A conversation that IBM i accepts and then ends within a minute, without
    printing a file, counts as a refusal. The backoff starts again from 5 s
    only after a conversation has lasted a minute or printed a file.
  - An open that the router or the concentrator could not make (no route to
    IBM i, a refused circuit) is not a refusal by IBM i. It is retried
    without end: 5 s, doubling up to every 5 minutes. While IBM i still
    holds a session with the controller (its device session), the
    controller retries the open itself; once IBM i holds none, the
    controller ends and the recovery above takes over. Only one of the two
    retries at a time.
  - Varying the APPC controller (`SNUSVC`) off is not a stop either: the
    concentrator keeps trying until it is varied on again, or for 7 days.
- **On IBM i**, keep everything the printer needs in place across the
  interruption: the APPC controller `ONLINE(*YES)` and varied on, the 5494
  controller (`SNUPRT`) and the printer device (`SVCPRT01`) varied on, and
  the writer started. Run `CHGCTLAPPC CTLD(SNUSVC) SWTDSC(*NO)` so that IBM i
  keeps the LLC link up while no session is active. Otherwise the router
  dials IBM i for each attempt, which needs the settings in [IBM i settings
  for an idle guest](automatic-routing.md#ibm-i-settings-for-an-idle-guest).

The concentrator does not resume a controller that IBM i reaches with the
native LLC or AnyNet profile (one circuit for the whole link). That link
belongs to IBM i, which must dial it again.

## AnyNet

Use this instead of the LLC APPC controller when IBM i reaches the router
over IP. Only one APPC path to `SNUSNU.SVC` may be active, so vary any LLC
controller for it off first.

### 1. Create the AnyNet controller on IBM i

AnyNet finds the partner through the TCP/IP host table name
`LU.NETID.SNA.IBM.COM`; point it at the router's address:

```text
CHGNETA ALWANYNET(*YES)
CRTCTLAPPC CTLD(ANYSVC) LINKTYPE(*ANYNW) RMTNETID(SNUSNU) RMTCPNAME(SVC)
ADDTCPHTE INTNETADR('10.99.4.11') HOSTNAME((SVC.SNUSNU.SNA.IBM.COM))
VRYCFG CFGOBJ(ANYSVC) CFGTYPE(*CTL) STATUS(*ON)
```

`QAPPCTCP` (APPC over TCP/IP) must be running in `QSYSWRK`; it starts when
AnyNet is allowed and TCP/IP is active. The 5494 controller (step 3 of
[IBM i configuration](#ibm-i-configuration)) is unchanged.

### 2. Run the router with a per-session MPTN relay route

`local_*` names the IBM i system the router stands in for, `peer_*` the
concentrator's controller. `local_ip` must be assigned to a host interface
that reaches IBM i. Binding port 397 needs root or `CAP_NET_BIND_SERVICE`.
The lab file is `sna_router/examples/prtguest-anynet-relay.toml`:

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
url = "wss://concentrator.example/router/v1/ws"
token = "your-router-token"
target_cp = "SNUSNU.SVC"
target_lu = "SNUSNU.SVC"

[[route]]
from = "prtguest-anynet"
to = "upstream"
converter = "mptn_lu62_relay"
```

### 3. Start the mode

The APPC device is the one AnyNet created (`SVC00` in the lab), so name only
the remote location:

```text
STRMOD RMTLOCNAME(SVC) MODE(QRMTWSC) RMTNETID(SNUSNU)
```

Over AnyNet, IBM i negotiates 1536-byte printer RUs instead of the 1408 it
uses over LLC. The concentrator handles both.

## Troubleshooting

- **`SNUPRT`/`SVCPRT01` stay VARY ON PENDING:** the link is up, but `STRMOD`
  (step 5) has not run, or ran without `RMTNETID(SNUSNU)`.
- **The printer is gone after varying `SNUPRT` off and on (mode left
  started):** on vary-off IBM i asks the controller for its maintenance
  statistics (REQMS), which the concentrator answers, and keeps the
  controller session. On vary-on it ends the old controller conversation, and
  the concentrator starts a new one 5 s later (later if the old one lasted
  under a minute and printed nothing). When IBM i instead ends the
  controller session, the concentrator retries after 5 s, 10 s and then every
  20 s, so the printer returns soon after the vary-on without `STRMOD`. Each
  refused attempt makes IBM i start a `QND5MAIN` job that ends with `CPF9357`
  reason 1 and a job log, so after 6 refusals in a row the concentrator stops
  and logs *5494 controller stopped*, with the `D822` status and the failing
  job. For a session-carried controller it then tries again after its
  recovery backoff (see [Recovery after an
  interruption](#recovery-after-an-interruption)), so varying `SNUPRT` on is
  enough. Otherwise vary `SNUPRT` on, then run `ENDMOD` and `STRMOD` for
  `QRMTWSC` (a new host BIND resumes the retries).
- **IBM i drops an LLC link that has carried no sessions for a while:** the
  APPC controller's `DSCTMR(170 30)` default disconnects about 30 s after the
  last session ends, once the link has been up for 170 s. The retry delays
  after IBM i ends or refuses the controller stay below 30 s for that
  reason, and the concentrator keeps the controller session bound while
  IBM i refuses its conversation.
- **IBM i keeps state for sessions that no longer exist:** with the native
  profile, never restart the router or the concentrator, or end the LLC link,
  while `SNUPRT` has active sessions. Vary `SNUPRT` off first.
  Session-carried controllers resume by themselves (see [Recovery after an
  interruption](#recovery-after-an-interruption)); the concentrator logs
  `printer controller resuming` for each attempt and `printer controller
  stopped by IBM i` after `ENDMOD`.
- **`VRYCFG SNUPRT *OFF` takes a minute or more, or `QSYSOPR` keeps receiving
  `CPF9357` reason 1** (the concentrator logs `D822 status 8912`): IBM i's
  controller state is wedged. Try these in order, stopping when the printer
  returns: answer outstanding inquiries; end any `QND5MAIN` jobs
  (`WRKACTJOB`); vary `SNUPRT` off and on; vary `SNUSVC` off and on; run
  `STRMOD` again; IPL as a last resort.
- **`QSYSOPR` has `CPA58D1` (*Controller SNUPRT failed*) and the concentrator
  logs `D822 status 8909`:** IBM i's recovery limit was reached (see
  [Recovery after an interruption](#recovery-after-an-interruption)).
  1. Reply `G` (not `R`: after `R` the next interruption asks again).
  2. Stop it recurring:

     ```text
     CHGCTLRWS CTLD(SNUPRT) CMNRCYLMT(1 0)
     ```
- ***Mode QRMTWSC already started* after an earlier failure:** vary `SNUSVC`
  off and on, then repeat step 5.
- **The writer waits on *Device SVCPRT01 not available (C R)*:** it was
  started before `SVCPRT01` became active. Reply `R` once the device is
  active.
- **The writer reports `CPA3387` (device not available):** check that the
  router is connected and that `SVCPRT01` is active, then reply `R`.
- **Checking the concentrator side:** it logs `printer circuit open` when the
  link reaches it and `printer file stored` for each file. Run it with
  `SNUSNU_SNA_DEBUG=1` to log every PIU.

The protocol and the lab history are in the [printer lab record](printer-lab.md).
