# Printing from IBM i

The concentrator emulates an IBM 5494 remote workstation controller with one
IBM 3812 printer. An IBM i system that defines a 5494 controller pointing at
it can print to that printer; each spool file appears in the print queue of
the account that owns the router (**Prints** in the web UI, `/prints`), with
a greenbar preview and a PDF download. Print data is stored as raw SCS.

Verified with IBM i V5R4 over native LLC (2026-11-30). AnyNet (TCP62) and
Enterprise Extender carriers are not supported yet.

## How it fits together

- The concentrator advertises the CP `SNUSNU.SVC` and, under it, the LU
  `SNUSNU.SVC` (the 5494 controller) and `SNUSNU.PRINTER` (an alias).
- Your router is LLC-facing on the IBM i LAN and presents a managed virtual
  MAC for `SNUSNU.SVC` (see [managed virtual MACs](virtual-llc-mac.md)). The
  IBM i APPC controller dials that MAC.
- Jobs belong to the authenticated router owner. Nothing in the print data
  selects the account. The device name shown with each job is
  `SNUSNU.SVC/01`; the IBM i device description name is not sent on the wire.
- A file is stored only when IBM i closes it. If the link drops mid-file,
  the partial data is discarded and IBM i prints the file again from the
  start once the writer restarts.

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

6. Start a writer and print:

   ```text
   STRPRTWTR DEV(SVCPRT01)
   DSPLIB LIB(QGPL) OUTPUT(*PRINT)
   ```

   The writer first asks to load form type `*STD`; reply `G`, or start it
   with `STRPRTWTR DEV(SVCPRT01) FORMTYPE(*ALL *NOMSG)` to skip that
   inquiry. Spool files on the `SVCPRT01` output queue then print one after
   another; each becomes a separate job in **Prints**, titled from its
   listing header.

To stop, end the writer (`ENDWTR SVCPRT01`). `ENDMOD RMTLOCNAME(SVC)
DEV(SVC) MODE(QRMTWSC) RMTNETID(SNUSNU)` resets the mode; the concentrator
accepts the reset, ends its controller session and keeps the link and the
printer's device session, so a later `STRMOD` brings the printer back; IBM i
reuses the existing device session for the next file (verified live on
V5R4, 2026-11-30). Varying `LLCPRT` off and on also works.

## Troubleshooting

- `SNUPRT`/`SVCPRT01` stay **VARY ON PENDING**: the link is up but
  `STRMOD` (step 5) has not run, or ran without `RMTNETID(SNUSNU)`.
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
