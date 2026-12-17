# snusnu

Snusnu connects SNA sites over authenticated WebSocket circuits. To join, register at [snusnu.crusty.computer](https://snusnu.crusty.computer) and run the Rust router, `snusnu-router`, on a Linux machine on your IBM i system's LAN. The site's Help pages walk through setup.

## Getting started

1. Register at [snusnu.crusty.computer](https://snusnu.crusty.computer) and follow its [initial setup](https://snusnu.crusty.computer/help/setup) page.
2. Download the router binary from your gateway page. Linux release binaries are also published on GitHub Releases from `vX.Y.Z` tags; see [Releasing](docs/releasing.md).
3. Configure it: [router configuration](docs/router-config.md) and [runtime status](docs/router-runtime.md).

## What it does

- The router handles local links (LLC2, Enterprise Extender, AnyNet) and authenticated WebSocket circuits.
- The concentrator publishes live CP/LU reachability.
- It embeds an APING responder at `SNUSNU.PING` under `SNUSNU.SVC`.
- `SNUSNU.SVC` is the APPN network node server of members' end nodes: it answers their searches from the directory and routes their sessions on. See [automatic routing](docs/automatic-routing.md#snusnusvc-as-network-node-server).
- It runs an IBM 5494 printer controller at `SNUSNU.SVC` that stores IBM i spool files in each owner's print queue. See [Printing from IBM i](docs/printer.md) (5494 remote workstation controller over LLC).

## Documentation

- [Architecture and current scope](docs/architecture.md)
- [Route advertisements](docs/route-advertisements.md) and [WebSocket protocol](docs/websocket-protocol.md)
- [Reusable Go SNA packages](sna/README.md) and [APING lab evidence](docs/test-vectors/aping-v4r4.md)
- [Go concentrator setup](concentrator/README.md) and [isolated QA environment](concentrator/QA.md)
- [Configuring a System/36 (SSP)](docs/s36-ssp.md) for APPC or APPN over snusnu, on SIM/36
- Lab records: [LLC2](docs/llc-lab.md), [Enterprise Extender](docs/ee-lab.md), [AnyNet](docs/anynet-lab.md), and [cross-NETID gateway](docs/cross-netid-lab.md)

## Development

Enable the repository's staged-tree CI checks in a clone:

```sh
git config core.hooksPath .githooks
```
