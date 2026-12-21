# Concentrator web service

This page is the concentrator's build and configuration reference. For an isolated database with test accounts and router clients, use the [QA binary](QA.md).

The Go binary contains the HTML templates (`internal/server/templates/`), passkey browser code, and Bootstrap 5.3.8 CSS/JS, and serves them from `/assets/`; no CDN is needed. If reCAPTCHA is enabled, its widget still loads Google's live script, as the [reCAPTCHA v2 integration](https://developers.google.com/recaptcha/docs/display) requires.

## Local development

### 1. Run it

```sh
cd concentrator
export SNUSNU_DEV=1
export SNUSNU_ORIGIN=http://localhost:8080
export SNUSNU_DB_DRIVER=sqlite
export SNUSNU_DB_DSN=snusnu.db
export SNUSNU_MFA_KEY="$(openssl rand -hex 32)"
go run ./cmd/snusnu-concentrator
```

Keep `SNUSNU_MFA_KEY` stable across restarts: it encrypts stored TOTP secrets.

### 2. Register

Register at `http://localhost:8080/register`. In development mode the six-digit verification code is written to the service log. Codes expire after 10 minutes and allow five attempts.

### 3. Promote an administrator

After verifying a user:

```sh
go run ./cmd/snusnu-concentrator -promote-email you@example.com
```

The command uses the same database environment variables and exits without starting the server.

### Reset a user's MFA

If a user loses every MFA factor, an operator with database access can clear their factors and active sessions, so they can sign in and enroll again:

```sh
go run ./cmd/snusnu-concentrator -reset-mfa-email user@example.com
```

### Edit the web pages

The pages are Go [`html/template`](https://pkg.go.dev/html/template) files under `internal/server/templates/`, embedded in the binary at build time:

| Path | Holds |
|---|---|
| `layout.tmpl` | Page shell and navigation; defines `layout` |
| `partials/*.tmpl` | Shared fragments, one `{{define}}` each |
| `pages/<name>.tmpl` | One page; defines `content`. The code renders it as `<name>` |

1. Serve the templates from the checkout instead of the binary:

   ```sh
   export SNUSNU_TEMPLATE_DIR=internal/server/templates
   go run ./cmd/snusnu-concentrator
   ```

2. Edit a file and reload the page. No restart is needed.
3. Run `go test ./internal/server -run TestTemplates`. A broken template stops the concentrator at startup.

`{{-` and `-}}` trim the whitespace beside them. They keep line breaks out of the output where a space would show, such as between inline elements.

### Build version

The page footer, the startup log and `-version` show the build version. Stamp it as the latest tag and the short commit, for example `v0.1.0-8048556`:

```sh
go build -ldflags "-X github.com/friedkiwi/snusnu/concentrator/internal/server.Version=$(git describe --tags --abbrev=0)-$(git rev-parse --short HEAD)" ./cmd/snusnu-concentrator
```

An unstamped build shows `dev`, or `dev-<commit>` when built in a git checkout.

## Configuration

| Variable | Purpose |
| --- | --- |
| `SNUSNU_LISTEN` | Listen address and port, default `:8080` (all interfaces); `-listen` overrides it. Serves HTTPS when TLS is configured (see [TLS and ACME](#tls-and-acme)), otherwise plain HTTP |
| `SNUSNU_DB_DRIVER` | `sqlite` (default) or `postgres` |
| `SNUSNU_DB_DSN` | SQLite filename (default `snusnu.db`) or PostgreSQL connection URL |
| `SNUSNU_ORIGIN` | Public origin; HTTPS required outside development |
| `SNUSNU_MFA_KEY` | Persistent 64-character hex key for TOTP secret encryption |
| `SNUSNU_METRICS_KEY` | Optional bearer key for `GET /metrics`; the endpoint is disabled when unset |
| `SNUSNU_DEV` | `1` for local HTTP and verification-code logging |
| `SNUSNU_SNA_DEBUG` | `1` to write full SNA PIUs, circuit state and local service state to stderr; these records can include application data |
| `SNUSNU_SMTP_ADDR` | SMTP host and port with STARTTLS, required outside development |
| `SNUSNU_SMTP_FROM` | Verified sender address, required outside development |
| `SNUSNU_SMTP_USER`, `SNUSNU_SMTP_PASSWORD` | SMTP credentials, when the server requires them |
| `SNUSNU_RECAPTCHA_SITE_KEY` | Optional reCAPTCHA checkbox site key (`6L…`). Enable reCAPTCHA on a public deployment (see [Account security limits](#account-security-limits)) |
| `SNUSNU_RECAPTCHA_PROJECT`, `SNUSNU_RECAPTCHA_API_KEY` | Verify tokens with the Google Cloud reCAPTCHA API (`projects.assessments.create`): the Google Cloud project ID that owns the site key, and an API key restricted to the reCAPTCHA API. Set both with the site key |
| `SNUSNU_RECAPTCHA_SECRET` | Alternative to the project and API key: a legacy secret key for `siteverify`, where Google still offers one |
| `SNUSNU_DATA_DIR` | Directory for stored data, default `snusnu-data`; print spool files go in its `prints` subdirectory |
| `SNUSNU_PRINT_RETENTION_DAYS` | Days a print job is kept for users who have not chosen their own retention, default `30`; `-1` means no automatic purge unless a user chooses one |
| `SNUSNU_PRINT_RETENTION_MAX_DAYS` | Largest retention in days a user may choose, default `365`; `-1` means no upper limit, including "keep until deleted" |
| `SNUSNU_PRINT_QUOTA_BYTES` | Print data each account may store, including cached PDFs, default `1G` (1 GiB); a byte count with an optional `K`, `M`, `G` or `T` suffix (powers of 1024), or `-1` for no limit. See [Print storage limits](#print-storage-limits) |
| `SNUSNU_PRINT_QUOTA_JOBS` | Print jobs each account may store, default `10000`; `-1` means no limit |
| `SNUSNU_PRINT_MIN_FREE_BYTES` | Free space the data volume keeps: print data that would leave less is refused, default `1G`; same suffixes, `0` turns the check off |
| `SNUSNU_ROUTER_CREDENTIAL_GRACE_DAYS` | Days a revoked or expired router credential is kept before the `revoked-router-credentials` task deletes it, default `7`; 1 to 36500 |
| `SNUSNU_TEMPLATE_DIR` | Development only: serve web page templates from this directory and reread them on every request (see [Edit the web pages](#edit-the-web-pages)). Default empty: the templates built into the binary |
| `SNUSNU_RELEASE_BASE_URL` | Repository base for router download links on the onboarding and router pages, default `https://github.com/friedkiwi/snusnu`; links are `<base>/releases/download/v<version>/<asset>`, so a fork or mirror must keep that layout (see [Releasing](../docs/releasing.md)) |
| `SNUSNU_TRUSTED_PROXIES` | Comma-separated IP addresses and CIDR prefixes of reverse proxies whose `X-Forwarded-For` header gives the client IP, for example `127.0.0.1,10.0.0.0/8`; default empty (trust none, use the TCP peer address). See [Running behind a reverse proxy](#running-behind-a-reverse-proxy) |
| `SNUSNU_TLS_CERT_FILE`, `SNUSNU_TLS_KEY_FILE` | PEM certificate chain and private key; setting both serves HTTPS with them. Default empty |
| `SNUSNU_ACME_ENABLE` | `true` to serve HTTPS with certificates obtained and renewed automatically over ACME; default `false` |
| `SNUSNU_ACME_URL` | ACME directory URL, default Let's Encrypt production `https://acme-v02.api.letsencrypt.org/directory`; Let's Encrypt staging is `https://acme-staging-v02.api.letsencrypt.org/directory` |
| `SNUSNU_ACME_EMAIL` | Optional ACME account contact address |
| `SNUSNU_ACME_ACCEPT_TOS` | Must be `true` when ACME is enabled, to accept the certificate authority's terms of service; otherwise the concentrator refuses to start |
| `SNUSNU_ACME_DIRECTORY` | Where the ACME account, certificates and keys are stored, default `acme` under `SNUSNU_DATA_DIR` |
| `SNUSNU_ACME_CA_ROOT` | Optional PEM file of root certificates to trust for the ACME server's own HTTPS endpoint (private CAs, Pebble); default the system roots |
| `SNUSNU_ACME_DOMAINS` | Optional comma-separated certificate names; default the `SNUSNU_ORIGIN` host, which the list must include |
| `SNUSNU_REDIRECT_LISTEN` | Optional plain HTTP listen address, usually `:80`, that redirects to `SNUSNU_ORIGIN` and answers ACME HTTP-01 challenges; `-redirect-listen` overrides it. Default empty (no listener); requires TLS |
| `SNUSNU_TN5250_LISTEN` | Optional plain TN5250 listen address, usually `:5250`. Users sign on with their username and Telnet password and pass through to IBM i systems in the directory. The sign-on display warns that the connection is unencrypted. Default empty (no listener) |
| `SNUSNU_TN5250S_LISTEN` | Optional TN5250-over-TLS listen address, usually `:5251`, with the same certificate as HTTPS; requires TLS. Default empty. TN5250 keeps its own ports so a TN3270 gateway can listen on its own later |
| `SNUSNU_TN5250_IDLE_MINUTES` | Minutes without client input after which a pass-through ends, default `120`; 5 to 1440 |
| `SNUSNU_MANAGED_CP_LIMIT` | Managed virtual MAC addresses one owner's CP advertisements can allocate, retired ones included, default `64`; a CP beyond it is routed without a managed MAC (see [virtual LLC MACs](../docs/virtual-llc-mac.md)) |
| `SNUSNU_MANAGED_CP_ALLOCATIONS_PER_HOUR` | New managed MAC addresses per owner in any hour, default `16` |
| `SNUSNU_ROUTER_CIRCUITS_PER_PEER` | Circuits, pending or active, from one owner's routers to one target router, default `16`, at most `64` |
| `SNUSNU_ROUTER_PENDING_OPENS` | Circuit opens waiting for one target router's decision, default `32`, at most `64` |
| `SNUSNU_SERVICE_CIRCUITS_PER_OWNER` | Circuits from one owner to the concentrator's own services (APING, printer), default `8`, at most `64` |
| `SNUSNU_CIRCUIT_IDLE_TIMEOUT` | Resets a router-to-router circuit with no traffic in either direction for this Go duration (at least `1m`), default `24h`; `0` disables it. Circuits to the concentrator's services are exempt. See [WebSocket protocol limits](../docs/websocket-protocol.md#limits-applied-by-go) |

### Print retention

In **Settings → Print retention** each user chooses to follow the concentrator default, to delete prints after a number of days, or, only when `SNUSNU_PRINT_RETENTION_MAX_DAYS=-1`, to keep them until they delete them. The **Prints** page states the retention that applies. Both variables accept `-1` or 1 to 36500 days; `0` and other values stop the concentrator at startup.

| `SNUSNU_PRINT_RETENTION_DAYS` | `SNUSNU_PRINT_RETENTION_MAX_DAYS` | Effect |
| --- | --- | --- |
| `30` (default) | `365` (default) | Prints are deleted after 30 days; users may choose 1 to 365 days. |
| `N` | `-1` | Prints are deleted after N days; users may choose any number of days or keep prints until they delete them. |
| `-1` | `-1` | Nothing is purged automatically; a user who chooses a number of days has their prints purged after it. |
| `-1` | `M` | Rejected at startup: a default of "keep" cannot be within a finite maximum. |
| `N` greater than `M` | `M` | Rejected at startup. |

- **Lowering the maximum** does not rewrite saved choices. The purge treats a longer choice, including "keep until deleted", as the maximum, and Settings tells the user. Raise the maximum again and the saved choice applies again; prints purged in between are gone.
- **Purge expired prints** (`purge-expired-prints`) deletes each expired job's database row, then its spool file, and tolerates a file that is already missing.
- **Print orphan files** (`print-orphan-files`) removes spool files and cached PDFs (`<uuid>.scs`, `<uuid>.pdf`) with no job, and leftover temporary files (`<uuid>.tmp`, `<uuid>.pdf-*.tmp`), once they are ten minutes old, so a print being saved is never touched.
- Both tasks run at startup and hourly by default (see [Scheduled tasks](#scheduled-tasks)).
- Deleting an account deletes its print jobs and their spool files immediately.
- **Partial files.** A printer file that is still arriving is kept in a `printer-*.partial` file in the same directory until the host ends it. At startup, before any printer can connect, the concentrator deletes every such file left by an earlier process; the host must resend those files. **Stale printer spools** (`printer-stale-spools`, hourly) deletes later leftovers, for example after a failed removal, but never a file a connected printer circuit is writing or one modified within the last hour.

### Print notifications

A user can turn on **Settings → Print notifications → Email me when a new print arrives** (off by default).

- When a print is stored for a user with the option on and a verified address, the concentrator emails a link to the print (`SNUSNU_ORIGIN/prints/<id>`) and the details known about it, never the print itself.
- A background worker sends the emails, so storing a print never waits for, or fails because of, the mail server. Delivery failures are logged.
- Each user gets at most 2 such emails per minute. Further prints in that minute are stored without an email, and the skip is logged.
- Without `SNUSNU_SMTP_ADDR` and `SNUSNU_SMTP_FROM` the option is shown disabled.

### Print storage limits

Each account (router owner) may store at most `SNUSNU_PRINT_QUOTA_BYTES` of print data and `SNUSNU_PRINT_QUOTA_JOBS` jobs. No print data is accepted that would leave less than `SNUSNU_PRINT_MIN_FREE_BYTES` free on the volume holding `SNUSNU_DATA_DIR`.

- Limits are checked as each piece of a file arrives, before the controller acknowledges it to IBM i, and again when the file completes. Files still arriving on other circuits of the same account count too.
- A refused file is never stored in part. The 5494 controller answers IBM i with a negative response (sense `08120000`) for that file and keeps its sessions, the concentrator logs `printer file refused`, and IBM i keeps the spool file (see [When print storage is full](../docs/printer.md#when-print-storage-is-full)).
- The **Prints** page shows each user's use against the limits.
- A greenbar PDF is cached next to its spool file on first download and counts towards the byte limit. When it would not fit, the PDF is rendered for that download only. Schema version 16 adds `print_jobs.pdf_byte_count`.
- At most three previews or PDF renders run at once across all users; a request that waits more than 30 seconds for one gets HTTP 503. The preview shows the first 100 pages.
- PDF and raw SCS downloads may take up to ten minutes to send, whatever the server's normal write timeout.

A print's title and its IBM i job and spool file details come only from the file separator page IBM i sends before each spool file, so start the IBM i writer with `FILESEP(1)` (see [Printing from IBM i](../docs/printer.md#job-and-spool-file-details)). The separator page is not stored as a job or in the spool file. Prints without one are shown as *Untitled print* with instructions. Schema version 14 adds the nullable metadata columns to `print_jobs` and clears the titles that earlier versions derived from print contents.

The printer service remembers each 5494 controller that IBM i started with `STRMOD` (schema version 19 adds `printer_controllers`). When its sessions are lost, or after a restart, it starts them again toward IBM i itself, so printing resumes without an operator; see [Recovery after an interruption](../docs/printer.md#recovery-after-an-interruption).

### Scheduled tasks

Periodic work runs as named background tasks, like Gitea's cron tasks.

- The scheduler runs under the process lifecycle and stops on shutdown.
- It never runs two instances of one task: a run still going when the task falls due again is skipped.
- A task's error or panic is logged and recorded as a failed run; it does not stop the process or other tasks.
- A run that a stopped process left marked as running is recorded as failed at the next startup, once the instance lease is held and before the scheduler starts.
- **Admin → Task scheduler** shows each task's schedule, whether it is running, its next run, and its last run's time, trigger, duration, state (success, failed or cancelled), result and error (administrators only).
  - **Run now** starts a task in the background; the page refreshes every 5 seconds while a task runs.
  - **Cancel** stops a running task; the run is recorded as cancelled, with who cancelled it.
- Every run stops after 10 minutes.

Each task takes three optional variables, where `<TASK>` is the task name in upper case with `-` replaced by `_`:

| Variable | Purpose |
| --- | --- |
| `SNUSNU_TASK_<TASK>_SCHEDULE` | `@every <duration>` (Go duration, at least `1m`, for example `@every 30m` or `@every 6h`), `@hourly`, `@daily` (or `@midnight`) or `@weekly`; times are UTC |
| `SNUSNU_TASK_<TASK>_ENABLED` | `true` or `false`; a disabled task runs only through **Run now** |
| `SNUSNU_TASK_<TASK>_RUN_AT_START` | `true` to also run the task when the concentrator starts |

| Task | Default schedule | Run at start |
| --- | --- | --- |
| `purge-expired-prints` | `@every 1h` | yes |
| `print-orphan-files` | `@every 1h` | yes |
| `expired-records` | `@every 1h` | no |
| `router-log-retention` | `@every 1h` | no |
| `sna-circuit-history` | `@every 1h` | no |
| `printer-stale-spools` | `@every 1h` | no |
| `revoked-router-credentials` | `@daily` | no |
| `node-reachability` | `@every 5m` | yes |
| `node-aping` | `@every 1h` | yes |
| `network-node-lus` | `@every 1h` | no |
| `dlus-probe` | `@daily`, disabled | no |

For example, `SNUSNU_TASK_PURGE_EXPIRED_PRINTS_SCHEDULE="@daily"` purges prints once a day.

- The task schedule decides when the purge runs; the retention variables decide what it deletes.
- With `SNUSNU_PRINT_RETENTION_DAYS=-1` and `SNUSNU_PRINT_RETENTION_MAX_DAYS=-1` the purge still runs, but deletes only the prints of users who chose a number of days.
- Disabling `purge-expired-prints` stops automatic purging for everyone, whatever the retention settings; the **Prints** page still states the configured retention.
- An invalid schedule, flag value or retention value stops the concentrator at startup.
- **Node status.** The directory's status column comes from two tasks:
  - `node-reachability` asks each router whether the system behind each CP route answers on its LAN (a connected link, or an LLC TEST response). Automatic-mode LLC and EE routers can answer; others leave the status unknown.
  - `node-aping` runs APING from `SNUSNU.PING` to each LU 6.2, like `VFYAPPCCNN`, and stores the system type the partner's APINGD reports (for example `OS/400`). It skips the LUs of a CP that did not answer the last reachability probe.
  - A system shows **Up** after a current answer to either, **Down** when its CP stopped answering, and **Unknown** otherwise. Results not refreshed for 30 days are deleted.
  - Not every system runs APINGD. A system that answers but refuses the session or APINGD counts as up, without a system type. A failed APING alone never makes a system down.
- **LUs behind network nodes.** A router lists an LU it learns from a BIND of a member network node as hosted by the network node's CP. The directory marks such an LU *seen behind* the network node.
  - `network-node-lus` searches each network node, through `SNUSNU.SVC`'s CP-CP sessions with it, for each LU its router lists behind it: at most 64 per network node, the longest unverified first. A Found sends the router an `LuSighting`, which keeps the LU listed.
  - A Found counts only when the LU, its owning CP and every hop of the route are in the network node's NETID.
  - Sightings (Founds, and bound sessions with such an LU) are stored in `lu_sightings` and shown in the directory. Routers withdraw an LU, and the task deletes its row, 7 days after the last sighting.
  - Users who block, or are blocked by, the owner do not see these LUs.
- **DLUS probe** (`dlus-probe`) asks a VTAM whether it serves `SNUSNU.SVC` as a dependent LU requester. It is disabled: run it with **Run now**.
  - `SNUSNU_DLUS_PROBE_CP` names the VTAM's CP (`NETID.CP`). It must be an LU 6.2 route of a connected router.
  - `SNUSNU_DLUS_PROBE_NODE_ID` is the internal PU's IDBLK and IDNUM as eight hex digits (default `05DE0001`). `SNUSNU_DLUS_PROBE_PU` optionally names the PU.
  - `SNUSNU.SVC` binds a CPSVRMGR session to the VTAM, accepts the VTAM's own, sends one REQACTPU and reports the BIND results, senses and answers. ACTPU and ACTLU are not answered; the pipe ends within a minute.
- **Revoked router credentials** (`revoked-router-credentials`) deletes router credential rows that were revoked (for example by token rotation) or expired more than `SNUSNU_ROUTER_CREDENTIAL_GRACE_DAYS` days ago. Authentication already ignores those rows, and a router's current credential is never deleted. No page lists past credentials; the grace period only keeps recently replaced rows for diagnosis.

### Listening, database and runtime

- **Listener.** The default binds all interfaces on port 8080. Use `-listen 127.0.0.1:8080` for loopback only or `-listen 192.0.2.10:8443` for one interface, or set `SNUSNU_LISTEN` to either value.
- **TLS.** Terminate TLS at a reverse proxy (see [Running behind a reverse proxy](#running-behind-a-reverse-proxy)) or let the concentrator serve HTTPS (see [TLS and ACME](#tls-and-acme)), and set `SNUSNU_ORIGIN` to the public HTTPS origin. The app checks the configured origin for passkeys and sets Secure session cookies on HTTPS origins.
- **Database choice.** SQLite is supported for development, testing, evaluation and small deployments; its single-writer bottleneck is accepted for simple operation. PostgreSQL is the production option and uses the same versioned migrations through pgx.
- **Single instance.** At startup the concentrator acquires an exclusive database lease and heartbeats it continuously; a second process on the same database refuses to start. Multi-instance operation is not supported. Stale live connection epochs and route advertisements are cleared only after the lease is acquired.
- **Built-in services.** At startup the concentrator publishes its reserved `SNUSNU.SVC` control point and `SNUSNU.PING` LU 6.2 service. An authenticated router can route APINGD traffic to that LU. The service answers APING version, echo, no-echo, and orderly deallocation within the concentrator process. The managed CP address is `02:53:4e:ff:ff:ff`; user accounts cannot claim the `SNUSNU` NETID. APING accepts complete mapped data in one SNA PIU, up to 1496 bytes including the nine-byte TH/RH header. Larger APING packets and chained RUs are not yet supported.
- **Database failures.** The database is a required runtime dependency. Brief asynchronous write failures are retried. Exhausted router-log or SNA-circuit-history writes, sustained heartbeat failure, or loss of the singleton lease make the process unready and trigger a bounded graceful shutdown; the process exits nonzero so its supervisor can restart it. Production supervisors should restart on failure with backoff while PostgreSQL is unavailable. Unpersisted operational records may be discarded when the shutdown deadline expires; there is no separate local durability spool.

### PostgreSQL

PostgreSQL 18, the major version Ubuntu 26.04 ships, is supported, and CI runs the full test suite against it. Older major versions are not tested.

The role needs no superuser, `CREATEDB` or `CREATEROLE` privilege. It must own the concentrator's database, which on PostgreSQL 15 and later also lets it create tables in the `public` schema. At startup the concentrator applies pending schema migrations itself, one version per transaction under an advisory lock. As a superuser:

```sql
CREATE ROLE snusnu LOGIN;
CREATE DATABASE snusnu OWNER snusnu;
```

Set `SNUSNU_DB_DRIVER=postgres` and `SNUSNU_DB_DSN` to a [pgx connection string](https://pkg.go.dev/github.com/jackc/pgx/v5/pgconn#ParseConfig):

```sh
# Local server over its Unix socket, with peer authentication
SNUSNU_DB_DSN='postgres:///snusnu?host=/var/run/postgresql&user=snusnu&sslmode=disable'
# Remote server over TLS, checking the server certificate and host name
SNUSNU_DB_DSN='postgres://snusnu:PASSWORD@db.example.net:5432/snusnu?sslmode=verify-full&sslrootcert=/etc/snusnu/db-ca.pem'
```

- Use `sslmode=disable` on a local Unix socket, where TLS does not apply, and `sslmode=verify-full` for a remote server. Without `sslmode`, pgx tries TLS but does not verify the server.
- The process opens at most 10 database connections. `-promote-email` and `-reset-mfa-email` open their own while they run, so `max_connections` must leave room for them beyond the running concentrator.

#### Running the tests against PostgreSQL

`go test ./...` uses SQLite by default. Set `SNUSNU_TEST_POSTGRES_DSN` to run the `internal/store`, `internal/server` and `internal/webtls` tests against PostgreSQL. Each test creates its own schema in that database and drops it at the end, so tests run in parallel; the role only needs to own the database. With a throwaway container:

```sh
docker run -d --name snusnu-test-pg --rm -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:55432:5432 --tmpfs /var/lib/postgresql postgres:18
docker exec snusnu-test-pg psql -U postgres -c "CREATE ROLE snusnu LOGIN PASSWORD 'snusnu'" -c "CREATE DATABASE snusnu OWNER snusnu"
export SNUSNU_TEST_POSTGRES_DSN='postgres://snusnu:snusnu@127.0.0.1:55432/snusnu?sslmode=disable'
go test ./...
go test -race ./internal/server ./internal/store
docker stop snusnu-test-pg
```

### TLS and ACME

By default the concentrator serves plain HTTP and expects TLS to be terminated elsewhere, so development and QA setups are unchanged. It can instead serve HTTPS itself, so a single binary runs directly on a public VM, as Gitea can. Choose one:

- **Certificate files.** Set `SNUSNU_TLS_CERT_FILE` and `SNUSNU_TLS_KEY_FILE`. The certificate must cover the `SNUSNU_ORIGIN` host. The files are read at startup; restart after replacing them.
- **ACME.** Set `SNUSNU_ACME_ENABLE=true` and `SNUSNU_ACME_ACCEPT_TOS=true`. Certificates come from `SNUSNU_ACME_URL` (Let's Encrypt production by default) through [CertMagic](https://github.com/caddyserver/certmagic), the library Gitea uses, and are renewed in the background. They are stored in `SNUSNU_ACME_DIRECTORY` (default `snusnu-data/acme`) and reused at the next start; keep that directory private and persistent. While trying a deployment out, use Let's Encrypt staging, `SNUSNU_ACME_URL=https://acme-staging-v02.api.letsencrypt.org/directory`: its rate limits are generous, but browsers do not trust its certificates.

The two cannot be combined. With either:

- `SNUSNU_LISTEN` (or `-listen`) is the HTTPS address, usually `:443`, and `SNUSNU_ORIGIN` must be an `https://` URL; otherwise the concentrator refuses to start.
- The web UI and the router WebSocket (`wss://<host>/router/v1/ws`) share that listener. The UI may use HTTP/2; routers use HTTP/1.1 for the WebSocket upgrade.

The certificate names are the `SNUSNU_ORIGIN` host, or `SNUSNU_ACME_DOMAINS` if set, which must then include that host. ACME needs DNS names that resolve to this machine; IP addresses and wildcards are rejected. The CA validates each name with one of two challenges:

- **TLS-ALPN-01** on the HTTPS listener. Always enabled; the CA must reach the listener on port 443.
- **HTTP-01** on the redirect listener. Enable it with `SNUSNU_REDIRECT_LISTEN=:80` (or `-redirect-listen :80`); the CA must reach it on port 80. That listener also redirects every other request to `SNUSNU_ORIGIN` with the same path and query (301 for GET and HEAD, 308 otherwise). It never uses the request's Host header.

Other details:

- **Privileged ports.** Ports 80 and 443 are privileged. Run the binary with the `CAP_NET_BIND_SERVICE` capability (for systemd, `AmbientCapabilities=CAP_NET_BIND_SERVICE`) or forward the ports to unprivileged ones. When forwarding, listen on the forwarded ports: challenges are answered on whatever ports the concentrator listens on.
- **`SNUSNU_ACME_CA_ROOT`** names a PEM file of roots to trust for the ACME server's own HTTPS endpoint. Only a private ACME CA or Pebble needs it; Let's Encrypt uses the system roots. It does not change which certificates browsers or routers trust.
- **Issuance failure.** The concentrator keeps serving, logs CertMagic's error and retries with backoff. Handshakes fail until a certificate is available.
- **Shutdown.** Graceful shutdown stops the HTTPS listener, the redirect listener and certificate maintenance together.

A minimal ACME deployment on a VM whose DNS name `snusnu.example.org` points at it:

```sh
export SNUSNU_ORIGIN=https://snusnu.example.org
export SNUSNU_LISTEN=:443
export SNUSNU_REDIRECT_LISTEN=:80
export SNUSNU_ACME_ENABLE=true
export SNUSNU_ACME_ACCEPT_TOS=true
export SNUSNU_ACME_EMAIL=ops@example.org
```

#### Testing ACME

`TestPebbleACME` in `internal/webtls` gets certificates from a local [Pebble](https://github.com/letsencrypt/pebble) ACME server, once through HTTP-01 and once through TLS-ALPN-01. Pebble really validates each challenge against the test process on `localhost`. The test then loads the sign-in page and opens a router WebSocket over the issued certificate. Normal `go test ./...` runs skip it. To run it:

```sh
mkdir -p /tmp/pebble && cd /tmp/pebble
GOBIN=$PWD/bin go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.10.3
cp -r "$(go env GOMODCACHE)/github.com/letsencrypt/pebble/v2@v2.10.3/test/certs" certs && chmod -R u+w certs
cd -   # back to concentrator/
SNUSNU_PEBBLE=/tmp/pebble/bin/pebble SNUSNU_PEBBLE_CERTS=/tmp/pebble/certs go test ./internal/webtls -run TestPebbleACME -v
```

If `go install` did not download the module, run `go mod download github.com/letsencrypt/pebble/v2@v2.10.3` first. Set `SNUSNU_PEBBLE_ALWAYS_VALID=1` to make Pebble skip validation (`PEBBLE_VA_ALWAYS_VALID=1`).

To test against Let's Encrypt staging on the real VM before going live:

1. **DNS and firewall.** Point the DNS name in `SNUSNU_ORIGIN` at the VM and allow inbound TCP 80 and 443.
2. **Start on staging.** Use the settings above plus `SNUSNU_ACME_URL=https://acme-staging-v02.api.letsencrypt.org/directory`, and a separate `SNUSNU_ACME_DIRECTORY` (for example `snusnu-data/acme-staging`) so staging state never mixes with production state.
3. **Check.** Within a minute the log shows `certificate obtained successfully`. `curl -vk https://snusnu.example.org/login` should show a Let's Encrypt staging intermediate as issuer (named with `(STAGING)`), and `curl -I http://snusnu.example.org/login` should return a 301 to the HTTPS origin. A router connecting to `wss://snusnu.example.org/router/v1/ws` reports a certificate error unless the staging root is added to its trust store.
4. **Repeat a challenge.** Stop the concentrator, delete the staging directory and start again. Test one challenge alone by omitting `SNUSNU_REDIRECT_LISTEN` (TLS-ALPN-01 only) or by blocking port 443 from outside while it obtains the certificate (HTTP-01 only).
5. **Go live.** Remove `SNUSNU_ACME_URL` (or set the production URL) and the staging directory setting, then restart for a trusted certificate.

### Running behind a reverse proxy

Behind a reverse proxy every request arrives from the proxy's address. By default the concentrator uses that address for the per-IP sign-in, registration and code rate limits and as the source IP recorded for router connections, so all users share one rate limit and one client making failed attempts can lock everyone else out. Set `SNUSNU_TRUSTED_PROXIES` to the proxy's address or network, for example for a proxy on the same host:

```sh
SNUSNU_TRUSTED_PROXIES=127.0.0.1,::1
```

- When the TCP peer is a trusted proxy, the concentrator reads `X-Forwarded-For` (all header lines, in order) from right to left and skips trusted addresses. The first untrusted address is the client.
- It never trusts the leftmost entry, because a client can put any value there. A malformed entry stops the walk at the last trusted hop.
- Requests from untrusted peers keep their peer address whatever headers they send. `X-Real-IP` and `Forwarded` are ignored.
- Configure the proxy to append the address it received the connection from to `X-Forwarded-For`, as nginx's `$proxy_add_x_forwarded_for`, Caddy and HAProxy's `option forwardfor` do.
- List only proxies you control: trusting a network clients can connect from lets them choose their address. An invalid entry stops the concentrator at startup.
- The proxy must pass WebSocket upgrades through to `/router/v1/ws`.

### Account security limits

Sign-in, registration and code checks are rate limited in the database (table `auth_attempts`), so the limits survive restarts. Each attempt is counted atomically before the password, code or passkey is checked, so parallel requests cannot exceed a limit. The limits are fixed and not configurable.

| What | Limit |
| --- | --- |
| Password sign-in | 10 failures per 15 minutes per client IP and per email address. A successful sign-in clears only the address's counter, not the IP's |
| Authenticator (TOTP) codes | 10 per 15 minutes per user. After 20 wrong codes in 24 hours, authenticator sign-in for that user is locked for the rest of the 24 hours and the user is emailed. The limits are per user, so signing in again with the password does not reset them. Each code is accepted once: a code whose 30-second step has already been used is refused |
| Passkey sign-in | 10 per 15 minutes per user, counted separately from TOTP so that TOTP guessing cannot lock out a passkey |
| Registration | 5 per hour per client IP and 100 per hour in total |
| Verification code resends | 3 per 15 minutes per address, 10 per hour per client IP and 200 per hour in total |
| Verification and password reset codes | 5 attempts per code, 10 wrong codes per account in 24 hours, and 30 code attempts per hour per client IP. Reaching the account limit discards the outstanding code, and no new code is sent for that account until the 24 hours end; for password reset the user is emailed |

- **No account enumeration.** Registering a taken address gives the same response as a new registration, and the address's owner is emailed at most once a day. Resending a verification code gives the same response whatever the address. A taken NETID is reported, because NETIDs are public in the directory.
- **Unverified accounts** are deleted by the `expired-records` task 24 hours after registration. Accounts already unverified when the concentrator was upgraded to schema version 15 get 24 hours from that task's first run.
- **reCAPTCHA** is optional, but a deployment reachable from the internet should enable it (`SNUSNU_RECAPTCHA_SITE_KEY` with either `SNUSNU_RECAPTCHA_PROJECT` and `SNUSNU_RECAPTCHA_API_KEY`, or a legacy `SNUSNU_RECAPTCHA_SECRET`). The global registration limit stops mass registration, but without a CAPTCHA a script can use up that limit and keep legitimate users from registering.
  - Registration and password-reset requests always ask for it. Sign-in asks only after a failed attempt from the same client address or against the same account in the current rate-limit window.
  - Each form carries its own action name (`REGISTER`, `PASSWORD_RESET`, `LOGIN`). A token is accepted only if it is valid and was issued for the origin's host name and for that action.

## Roles and current records

### Accounts and sign-in

- New accounts have the `user` role and must verify email before login. An administrator can verify a pending account manually from **Admin → Users**; this invalidates its outstanding verification code.
- MFA enrollment is optional, and users are never prompted to enroll. A user without a second factor goes straight to the global directory after the password and can add TOTP or a passkey from Settings. Once TOTP or a passkey is enrolled, it is required after the password on each login.
- **Remember me for 30 days** on the login page creates a persistent session cookie after the normal password and MFA flow. Unchecked sessions expire after 12 hours and use a browser-session cookie.
- The user card in the top-right navigation contains Profile, Settings, API keys, My blocklist and Sign out.

### Passwords

- **Self-service reset.** From the sign-in page, with a six-digit code sent to the verified email address. Codes expire after 10 minutes and allow five attempts; reset requests are rate limited and require reCAPTCHA when configured. Development mode logs the reset code, as it does verification codes.
- **Admin reset.** From the Users page or profile: a random temporary password is displayed once to the admin.
- Both reset paths revoke the user's browser sessions and API keys, keep enrolled MFA and router credentials, and require the new password for the next sign-in.
- **Changing the password in Settings** revokes the user's other browser sessions and, unless the user clears the box ticked by default, their API keys. Settings lists the active API keys.

### Routers

- The dashboard shows the user's named sna_router clients and their live CP/LU exports.
- Users can onboard a router, name it, pause or resume it, rotate its bearer credential, or remove it.
- Router credentials are separate from user API client credentials and are hashed at rest.
- The onboarding page shows the `wss://<host>/router/v1/ws` URL and the token once, with download links for the sna_router release this concentrator was built to recommend (Linux amd64 and arm64, `SHA256SUMS`, and the release page).
- Pausing and token rotation revoke the current connection epoch and withdraw its exports. The WebSocket service closes the affected socket on its next policy check.

### Directory, profiles and blocking

- The global directory and `/api/v1/directory` list live exports, including `SNUSNU.SVC` and its hosted LU `SNUSNU.PING`; the browser view links to owner profiles.
- Profiles support a username, optional first and last names, an optional PNG/JPEG picture, and an email visibility choice. Admins always see user email addresses, even when a profile hides them.
- Users can block another user on that user's profile; the store's forwarding policy denies flows in either direction between the two owners. Users can inspect and unblock entries on My blocklist.

### Managed MAC addresses

- The concentrator allocates managed virtual addresses from `02:53:4E:00:00:01` through `02:53:4E:FF:FF:FE` when user CPs are advertised. `02:53:4E:FF:FF:FF` belongs to `SNUSNU.SVC`.
- Users cannot select or retire these addresses. The global directory shows the assigned MAC and SAP for CPs and hosted LUs; administrators have a read-only allocation view.
- Assignments survive route withdrawal and disconnect. The `02:53:4E` prefix validates an address format, not the identity of a router.
- The WebSocket service sends versioned, server-stamped binding snapshots to every active, authorized router; they omit blocked peers and withdrawn routes. A router uses them only for the LLC endpoints it configures, so a router without LLC ports ignores them. Rust-published route snapshots remain MAC-free. The two-V4R4 WebSocket test used configured MACs independently of this address book.

### Diagnostics and flow records

- Router detail pages and the Flows page search the most recent 100 diagnostic entries by event, node, summary or source IP.
- The WebSocket relay records bounded event summaries, timestamps, direction, peer identity and source IP; records expire after 30 days. Local LLC packet decoding stays with Rust. Live route snapshots are validated and replaced atomically by epoch and revision.
- The Flows page shows recent inbound and outbound flow records. Admins see records for all users; regular users see only their own routers' records.
- Flow logging records a bounded hexadecimal prefix (up to 128 bytes) of Type 1 and SNA information fields for operational diagnosis. This is payload data and must be covered by the deployment's access-control, privacy, and retention policy. Circuit history stores transport metadata and counters, not payload.

### Administration and account deletion

- Admins can inspect all routers, search and page through router sessions and circuits on separate operations pages, and manage user roles and legacy planning records.
- Admins can search and page through the Users list, inspect all user blocklists, and delete another user after confirming with their own password.
- Users can delete their own account from Settings after password confirmation. Deletion revokes sessions and router credentials, cascades account-owned records, and retires managed CP addresses without reusing them.
- The last admin account cannot be deleted.

### API keys

- A user API key's bearer token is shown once at creation; only its SHA-256 hash is stored.
- Read-only endpoints expose the live global directory and flows. Flows use the key owner's current permissions, so administrators see all records and ordinary users their own.
- `/openapi.json` is generated from the same route registry and Go response types the server uses.
