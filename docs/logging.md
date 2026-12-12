# Rust router logging

This page covers what `snusnu-router` logs and how to choose the level and format.

- Logs go to standard error. The router does not rotate files itself.
- Each record has a UTC RFC 3339 timestamp, severity, module target, message, and relevant structured fields.
- Default level `info`, default format human-readable text. Set `SNUSNU_LOG_FORMAT=json` for one JSON record per line; text and JSON both go to standard error.
- An invalid format or `RUST_LOG` value stops startup with an error.

## Levels

| Level | What it records |
| --- | --- |
| `error` | Terminal router failures. |
| `warn` | Link timeouts, reconnects and delays, rejected or withdrawn routes, and backpressure. |
| `info` | Router and LLC startup, upstream connection and server-owned identity, CP route publication, circuit open/close, and LLC state changes. |
| `debug` | Every accepted Ethernet and WebSocket circuit packet, including a full hex dump and decoded fields. |
| `trace` | Ignored frames, queue and timer details, and other high-volume internal steps. |

Select the level with the standard `RUST_LOG` filter. Use `RUST_LOG=info` for normal operation.

```sh
RUST_LOG=debug                                               # debug records globally
RUST_LOG=snusnu_router=debug                                 # only the router binary
RUST_LOG=snusnu_router::endpoint=debug,snusnu_router=info    # one module target
```

For packet debugging, prefer a scoped filter: a global one can also enable logs from WebSocket and TLS dependencies.

## Packet records

- All packet records include ingress or egress direction and the local interface or route port.
- **Ethernet:** source and destination MAC addresses, 802.3 length, SAPs, command/response bit, LLC control type, sequence and acknowledgement numbers, and poll/final when present.
- **XID/TEST:** their exact information bytes.
- **SNA information:** byte length, and decoded transmission and request/response header fields when the bytes can be parsed safely. A segment or unknown format is identified as such; the router does not claim to decode a whole application message from one LLC frame.
- **WebSocket:** upstream host, resolved IP and port, server-owned router and connection identifiers, CP route names, circuit ID, and credit values where relevant.
- The bearer credential is never logged.

## Debug run in the lab

```sh
umask 077
export RUST_LOG=snusnu_router=debug
export SNUSNU_LOG_FORMAT=json
sudo --preserve-env=RUST_LOG,SNUSNU_LOG_FORMAT \
  target/debug/snusnu-router --lab-link sol5 sol4 \
  02:00:35:27:23:01 02:00:35:27:23:02 >>router.jsonl 2>&1
```

## Credentials

- For configured `[[concentrator]]` routes, the bearer credential is the `token` value in the TOML file; omitting it or setting it empty means no bearer credential. Keep a config containing a real token readable only by the router operator.
- The older `--remote-link` command reads `SNUSNU_ROUTER_TOKEN` from the environment; include it in `sudo --preserve-env` when needed.
- The router logs the upstream host and port, never the credential.

## Handling captured logs

Debug hex dumps can contain SNA sign-on data, screen contents, and other application data.

- Restrict access to captured files.
- Rotate and delete them according to the site's retention policy.
- Share excerpts only after checking their contents.
