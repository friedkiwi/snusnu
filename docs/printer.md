# Printing from IBM i

The concentrator emulates an IBM 5494 remote workstation controller with one
IBM 3812 printer. An IBM i system that defines a 5494 controller pointing at
it can print to that printer; each spool file appears in the print queue of
the account that owns the router (**Prints** in the web UI, `/prints`), with
a greenbar preview and a PDF download. Print data is stored as raw SCS.

Verified with IBM i V5R4 over native LLC and over AnyNet (SNA over TCP/IP,
TCP62) on 2026-11-30. Enterprise Extender carries the controller's
concurrent sessions, relayed whole by default ([router configuration](router-config.md#sessions-to-the-concentrator-sessions)),
but has not been verified against IBM i yet.

## How it fits together

- The concentrator advertises the CP `SNUSNU.SVC` and, under it, the LU
  `SNUSNU.SVC` (the 5494 controller) and `SNUSNU.PRINTER` (an alias).
- Over LLC, your router faces the IBM i LAN and presents a managed
  virtual MAC for `SNUSNU.SVC` (see [managed virtual MACs](virtual-llc-mac.md)).
  The IBM i APPC controller dials that MAC.
- Over AnyNet, the router listens on TCP/UDP port 397 and relays each of
  IBM i's LU 6.2 sessions onto one circuit (see [AnyNet](#anynet) below).
- The concentrator also accepts the carrier-neutral session profile
  (`CIRCUIT_PROFILE_SESSION_V1`, one circuit per LU session; see the
  [WebSocket protocol](websocket-protocol.md#session-circuits-to-the-printer-service)).
  Over LLC and AnyNet, a router route with `converter = "session_v1"`
  carries the printer that way (see the [LLC session
  carrier](router-config.md#llc-session-carrier-session_v1) and the
  [AnyNet session carrier](router-config.md#anynet-session-carrier-session_v1));
  the IBM i configuration below is unchanged. They await a live test, so
  the native profile stays the default for both.
- Jobs belong to the authenticated router owner. Nothing in the print data
  selects the account. The device name shown with each job is
  `SNUSNU.SVC/01`; the IBM i device description name is not sent on the wire.
- A file is stored only when IBM i closes it. If the link drops mid-file,
  the partial data is discarded and IBM i prints the file again from the
  start once the writer restarts.

## Managing prints

- **Read and unread.** A new job is unread: it is shown in bold with an
  "unread" badge, and the **Prints** menu link shows how many unread jobs
  you have. Opening the preview or downloading the PDF or the raw SCS marks
  a job read. Select jobs with their checkboxes and use **Mark selected
  read** or **Mark selected unread** to change it yourself.
- **Deleting.** **Delete…** on a job's page, **Delete selected…** on the
  list, or **Delete all read prints…** removes the jobs and their print data
  after a confirmation page. You can only delete your own jobs.
- **Retention.** Jobs are deleted automatically after a number of days. The
  concentrator sets the default and the maximum
  (`SNUSNU_PRINT_RETENTION_DAYS`, default 30, and
  `SNUSNU_PRINT_RETENTION_MAX_DAYS`, default 365); choose your own in
  **Settings → Print retention**. The **Prints** page states what applies
  ("Prints are deleted after N days" or "Prints are kept until you delete
  them").
  - `SNUSNU_PRINT_RETENTION_DAYS=-1`: no automatic purge for users who have
    not chosen a retention. It requires `SNUSNU_PRINT_RETENTION_MAX_DAYS=-1`.
  - `SNUSNU_PRINT_RETENTION_MAX_DAYS=-1`: no upper limit; users may also
    choose to keep prints until they delete them.
  - If the administrator lowers the maximum, saved choices above it,
    including "keep until deleted", are clamped to the new maximum when jobs
    are purged; the saved choice itself is not changed.

  The purge is the `purge-expired-prints` scheduled task, which runs at
  startup and hourly by default; administrators can see it and run it from
  **Admin → Operations → Scheduled tasks**. See the
  [concentrator README](../concentrator/README.md#print-retention) for the
  task settings.
- **Email notification.** Turn on **Settings → Print notifications → Email
  me when a new print arrives** to get an email for each stored print. It is
  off by default and sent only to a verified address. The email links to the
  print and lists the details known about it (title, spool file, job, source
  LU and gateway, pages, size, time received); it never contains or attaches
  the print itself. At most 2 emails per user are sent per minute; prints
  beyond that are stored as usual without an email, and the skip is logged.
  The option is disabled when the concentrator has no SMTP server configured.

## Job and spool file details

The concentrator names a print and records its IBM i job and spool file from
the file separator page that IBM i prints before each spool file. IBM i
sends that page as a print file of its own, immediately before the spool
file; the concentrator does not store it as a job, attaches its details to
the next file on the same printer circuit, and stores only the spool file's
SCS. The job page shows the spool file name and number, the qualified job
(number/user/name), the user, the job's system and the spool file's creation
date and time (V5R1 and later print the last two), plus every separator line
as printed. The list shows the spool file and job, and search matches the
spool file name and the qualified job, for example `003207/QSECOFR`.

A print is titled `QPRTLIBL (job 003207/QSECOFR/DSP04, file 6)`; a second or
later copy adds `, copy 2`.

Separator pages are off unless you turn them on. Either start the writer
with `STRPRTWTR DEV(SVCPRT01) FILESEP(1)` and reply `G` to the inquiry
`Print 1 separator pages for writer SVCPRT01. (G C 0-9)`, or set
`FILESEP(1)` on the printer file (`CHGPRTF` or `OVRPRTF`) and start the
writer with its default `FILESEP(*FILE)`. Separator pages for files are set
on the printer file or the writer; the output queue's `JOBSEP` job
separators and a device's `SEPPGM` separator program are different pages
and are not read.

Without a separator page a print has no title: it is listed as *Untitled
print*, and its page and the list explain how to turn separators on. The
concentrator does not derive a title from the print contents. Details are
dropped if another separator page arrives first (the later one is used) or
if the circuit, device session or file ends before the next file is
complete. Each separator applies to one file; when IBM i prints several
copies with a separator before each, every copy gets its own. The
separator is recognised by its layout (`*.label . . . : value` lines) and
must print the English `Job name`, `User name`, `Job number` and `File
name` lines with values, as IBM i does; a document of your own laid out
the same way but without those lines is stored as a print. English labels
are mapped to the fields above, and further lines with other labels are
kept and shown as printed. A separator page printed entirely in another
national language is not recognised: it is stored as a print of its own
and the spool file after it is untitled.
Jobs stored before this feature have no details and are shown as untitled.

## When print storage is full

The concentrator limits the print data each account stores and keeps a
minimum of free disk space (see [Print storage
limits](../concentrator/README.md#print-storage-limits)). The **Prints** page
shows your use against the limits and says when storage is full.

The limits are checked as each part of a file arrives, before it is
acknowledged to IBM i, and again when IBM i ends the file. When a file does
not fit, the concentrator refuses that file only: it drops what it has
received of it and answers IBM i on the printer's LU 4 session with a
negative response, sense `08120000` (*Insufficient resource*: the receiver
cannot act on the request because of a temporary lack of resources). The
link, the 5494 controller and the printer device stay active, and the rest
of the refused file is discarded as it arrives. Nothing of that file is
stored, and the concentrator logs `5494 controller refused printer file`
and `printer file refused` with the account and the limit that was reached.

What IBM i is expected to do, following the SNA rules for a chain that is
rejected (the sender ends the chain with `CANCEL` and owns the recovery):

- The spool file stays on the output queue; it has not printed.
- The writer stops on an inquiry message in `QSYSOPR` (or the writer's
  message queue) that reports the device error with sense data
  `08120000`, and the spool file is held or left ready to print again,
  depending on the reply.
- Once you have deleted prints (or the administrator has freed space),
  reply to retry, or end and start the writer. IBM i sends the file again
  from the start; there is no need to vary the controller or the printer.

If you retry while storage is still full, the same file is refused again.
Other files of other accounts are not affected. This refusal has not yet
been tried against a live IBM i system: the exact message, and whether
IBM i holds the file or ends the writer, are still to be confirmed. Older
concentrators ended the whole printer circuit instead, as if the link had
dropped.

## IBM i configuration

The names `LLCPRT`, `SNUPRT` and `ETHLINE` are examples. The commands
summarize values entered through the V5R4 prompts; prompt them (F4) to
confirm parameters on other releases.

1. Make sure automatic configuration is on (`WRKSYSVAL QAUTOCFG`, value
   `1`). IBM i creates the printer device itself when the controller reports
   it.

2. Create an APPC controller on the Ethernet line that targets the
   concentrator's control point. `ADPTADR` is the managed virtual MAC your
   router presents for `SNUSNU.SVC` (the lab used `02534EFFFFFF`):

   ```text
   CRTCTLAPPC CTLD(LLCPRT) LINKTYPE(*LAN) SWTLINLST(ETHLINE)
              RMTNETID(SNUSNU) RMTCPNAME(SVC) ADPTADR(02534EFFFFFF)
   ```

   An APPC device `SVC` (remote location `SVC`, remote network `SNUSNU`)
   must be attached to it; IBM i normally creates it automatically. If your
   system uses an APPN remote configuration list, it needs an entry for
   remote location `SVC` in network `SNUSNU` with control point `SVC`:

   ```text
   ADDCFGLE TYPE(*APPNRMT) APPNRMTE((SVC SNUSNU *NETATR SVC SNUSNU *NONE *NO))
   ```

3. Create the 5494 remote workstation controller. Its remote location is the
   5494's LU, `SNUSNU.SVC`:

   ```text
   CRTCTLRWS CTLD(SNUPRT) TYPE(5494) MODEL(1) LINKTYPE(*NONE)
             RMTLOCNAME(SVC) RMTNETID(SNUSNU)
   ```

4. Vary both controllers on:

   ```text
   VRYCFG CFGOBJ(LLCPRT) CFGTYPE(*CTL) STATUS(*ON)
   VRYCFG CFGOBJ(SNUPRT) CFGTYPE(*CTL) STATUS(*ON)
   ```

5. Start the `QRMTWSC` mode toward the controller. V5R4 does not do this
   by itself on this link; `RMTNETID` is required (without it `STRMOD`
   reports a route-selection error):

   ```text
   STRMOD RMTLOCNAME(SVC) DEV(SVC) MODE(QRMTWSC) RMTNETID(SNUSNU)
   ```

   The concentrator then brings the controller up. Within a few seconds
   IBM i creates printer device `SVCPRT01` (3812 model 1, class `*RMT`,
   address 01) under `SNUPRT` and varies it on. `WRKCFGSTS CFGTYPE(*CTL)
   CFGD(SNUPRT)` shows the controller and `SVCPRT01` active.

6. Start a writer with file separator pages and print:

   ```text
   STRPRTWTR DEV(SVCPRT01) FILESEP(1)
   DSPLIB LIB(QGPL) OUTPUT(*PRINT)
   ```

   The writer first asks to load form type `*STD`; reply `G`, or start it
   with `STRPRTWTR DEV(SVCPRT01) FORMTYPE(*ALL *NOMSG) FILESEP(1)` to skip
   that inquiry. It then asks `Print 1 separator pages for writer SVCPRT01.
   (G C 0-9)`; reply `G`. Spool files on the `SVCPRT01` output queue then
   print one after another; each becomes a separate job in **Prints**,
   named from its separator page (see [Job and spool file
   details](#job-and-spool-file-details)).

To stop, end the writer (`ENDWTR SVCPRT01`). `ENDMOD RMTLOCNAME(SVC)
DEV(SVC) MODE(QRMTWSC) RMTNETID(SNUSNU)` resets the mode; the concentrator
accepts the reset, ends its controller session, no longer resumes the
controller after an interruption, and keeps the link and the printer's
device session, so a later `STRMOD` brings the printer back; IBM i
reuses the existing device session for the next file (verified live on
V5R4, 2026-11-30). Varying `LLCPRT` off and on also works.

## Recovery after an interruption

A physical 5494 that loses its link starts its sessions again by itself,
and IBM i resumes printing. The concentrator's controller does the same
when IBM i's sessions reach it on session circuits (one circuit per LU
session: an automatic-mode LLC guest, the LLC or AnyNet session carrier,
or Enterprise Extender). After an interruption, printing resumes with no
operator action on IBM i; a file that was arriving is printed again from
the start.

- **What is remembered.** From IBM i's `STRMOD` of `QRMTWSC` toward the
  controller, the concentrator records the controller in its database:
  the account, IBM i's LU and CP, the router it came through and when it
  was last active. A concentrator restart or deploy keeps the record.
- **When it resumes.** When every session of a remembered controller is
  lost without an UNBIND (the router's connection to the concentrator
  dropped, IBM i's LLC link dropped, the router restarted), or after a
  concentrator restart, the concentrator starts a new controller that
  opens its SNASVCMG session (with the `QRMTWSC` CNOS) and then its
  `QRMTWSC` controller session toward IBM i, as a 5494 does at power on.
  IBM i then requests the printer PSID, binds the printer's device
  session again and the writer continues. The first attempt follows as
  soon as one of the account's routers advertises IBM i's LU again
  (within a couple of seconds, spread so that many printers do not start
  at once); without a route it retries after 5 s, then 10 s, 20 s and so
  on, doubling up to every 5 minutes. Only one attempt per controller is
  in flight. IBM i may bind the printer's device session again by itself
  before the attempt (its mode stays started); the attempt then opens the
  controller's sessions on that same controller and the device session
  carries on. An LLC router that keeps an idle guest advertised dials IBM i
  for the attempt (see [idle guests](automatic-routing.md#idle-guests-on-demand-state-and-dialling)).
  The opens are ordinary circuits from the concentrator: account policy,
  blocks, paused or revoked routers and the per-account service circuit
  limit apply to them.
- **What stops it.** Only `ENDMOD ... MODE(QRMTWSC)` (a CNOS reset)
  means "stop": the controller is forgotten until IBM i starts it again
  with `STRMOD`. A controller not active for 7 days is forgotten as well,
  and so are an account's controllers when the account is deleted.
- **When IBM i refuses it.** If IBM i refuses the controller (a negative
  BIND response or a refused conversation, normally because the 5494
  controller description `SNUPRT` is varied off), the concentrator keeps
  trying with the same backoff, up to every 5 minutes: a resumed
  controller gives up at the first refusal, one IBM i started after 6 (see
  [Troubleshooting](#troubleshooting)). Each refused attempt costs IBM i
  a `QND5MAIN` job ending in `CPF9357`, so run `ENDMOD` if the printer is
  to stay away. An open that the router or the concentrator could not
  make (no route to IBM i, a refused circuit) is not a refusal by IBM i
  and is simply retried. Varying the APPC controller (`LLCPRT`) off is
  not a stop either: the concentrator keeps trying until it is varied on
  again, or for 7 days.
- **On IBM i**, keep everything the printer needs in place across the
  interruption: the APPC controller `ONLINE(*YES)` and varied on, the
  5494 controller (`SNUPRT`) and the printer device (`SVCPRT01`) varied
  on, and the writer started. `CHGCTLAPPC CTLD(LLCPRT) SWTDSC(*NO)` is
  recommended so that IBM i keeps the LLC link up while no session is
  active; otherwise the router dials IBM i for each attempt, which needs
  the IBM i settings in [IBM i settings for an idle
  guest](automatic-routing.md#ibm-i-settings-for-an-idle-guest).

A controller that IBM i reaches with the native LLC or AnyNet profile (one
circuit for the whole link) is not resumed by the concentrator: the link
belongs to IBM i, which must dial it again.

## AnyNet

Use this instead of the LLC APPC controller when IBM i reaches the router
over IP. Only one APPC path to `SNUSNU.SVC` may be active, so vary any LLC
controller for it off first.

1. On IBM i, allow AnyNet and create an AnyNet APPC controller. AnyNet finds
   the partner through the TCP/IP host table name `LU.NETID.SNA.IBM.COM`;
   use the router's address:

   ```text
   CHGNETA ALWANYNET(*YES)
   CRTCTLAPPC CTLD(ANYSVC) LINKTYPE(*ANYNW) RMTNETID(SNUSNU) RMTCPNAME(SVC)
   ADDTCPHTE INTNETADR('10.99.4.11') HOSTNAME((SVC.SNUSNU.SNA.IBM.COM))
   VRYCFG CFGOBJ(ANYSVC) CFGTYPE(*CTL) STATUS(*ON)
   ```

   `QAPPCTCP` (APPC over TCP/IP) must be running in `QSYSWRK`; it starts
   when AnyNet is allowed and TCP/IP is active. The 5494 controller
   (step 3 above) is unchanged.

2. Run the router with a per-session MPTN relay route. `local_*` names the
   IBM i system the router stands in for, `peer_*` the concentrator's
   controller; `local_ip` must be assigned to a host interface that reaches
   IBM i, and binding port 397 needs root or `CAP_NET_BIND_SERVICE`. The
   lab file is `sna_router/examples/prtguest-anynet-relay.toml`:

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

3. Start the mode as over LLC; the APPC device is the one AnyNet created
   (`SVC00` in the lab), so name only the remote location:

   ```text
   STRMOD RMTLOCNAME(SVC) MODE(QRMTWSC) RMTNETID(SNUSNU)
   ```

Over AnyNet IBM i negotiates 1536-byte printer RUs instead of the 1408 it
uses over LLC; the concentrator handles both.

## Troubleshooting

- `SNUPRT`/`SVCPRT01` stay **VARY ON PENDING**: the link is up but
  `STRMOD` (step 5) has not run, or ran without `RMTNETID(SNUSNU)`.
- Varying `SNUPRT` off and on (mode left started): on vary-off IBM i asks
  the controller for its maintenance statistics (REQMS), which the
  concentrator answers, and keeps the controller session; on vary-on it
  ends the old controller conversation and the concentrator starts a new
  one 5 s later. When IBM i instead ends the controller session, the
  concentrator retries it after 5 s, 10 s and then
  every 20 s, so the printer returns soon after the vary-on without
  `STRMOD`. Each refused attempt makes IBM i start a `QND5MAIN` job that
  ends with `CPF9357` reason 1 and a job log, so after 6 refusals in a row
  the concentrator stops and logs *5494 controller stopped*, with the
  `D822` status and the failing job. For a session-carried controller
  the concentrator then tries again after its recovery backoff (see
  [Recovery after an interruption](#recovery-after-an-interruption)), so
  varying `SNUPRT` on is enough; otherwise vary `SNUPRT` on, then run
  `ENDMOD` and `STRMOD` for `QRMTWSC` (a new host BIND resumes the
  retries).
- IBM i drops an LLC link that has carried no sessions for a while: the
  APPC controller's `DSCTMR(170 30)` default disconnects about 30 s after
  the last session ends once the link has been up for 170 s. The retry
  delays stay below 30 s for that reason, and the concentrator keeps the
  controller session bound while IBM i refuses its conversation.
- With the native profile, never restart the router or the concentrator,
  or end the LLC link, while `SNUPRT` has active sessions. Vary `SNUPRT`
  off first; otherwise IBM i keeps controller state for sessions that no
  longer exist. Session-carried controllers resume by themselves (see
  [Recovery after an interruption](#recovery-after-an-interruption)); the
  concentrator logs `printer controller resuming` for each attempt and
  `printer controller stopped by IBM i` after `ENDMOD`.
- IBM i's controller state is wedged when `VRYCFG SNUPRT *OFF` takes a
  minute or more, or `QSYSOPR` keeps receiving `CPF9357` reason 1 (the
  concentrator logs `D822 status 8912`). Recover in this order, stopping
  when the printer returns: answer outstanding inquiries; end any
  `QND5MAIN` jobs (`WRKACTJOB`); vary `SNUPRT` off and on; vary `LLCPRT`
  off and on; run `STRMOD` again; IPL as a last resort.
- `STRMOD` reports *Mode QRMTWSC already started* after an earlier failure:
  vary `LLCPRT` off and on, then repeat step 5.
- A writer started before `SVCPRT01` became active waits on *Device
  SVCPRT01 not available (C R)*; once the device is active, reply `R`.
- The writer reports `CPA3387` (device not available): check that the
  router is connected and that `SVCPRT01` is active, then reply `R`.
- The concentrator logs `printer circuit open` when the link reaches it and
  `printer file stored` for each file. Run it with `SNUSNU_SNA_DEBUG=1` to
  log every PIU.

The protocol and the lab history are in the [printer lab record](printer-lab.md).
