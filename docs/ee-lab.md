# Enterprise Extender V5R4 lab

On 2026-11-01, two V5R4 OS/400 guests completed `STRPASTHR`, remote sign-on, and `ENDPASTHR` through the Rust router's configured EE↔EE UDP relay. The relay carried XID3 activation on UDP 12000 and HPR UI traffic on UDP 12000, 12001, and 12003.

- The router now labels this attachment `hpr_ip`, for the HPR/IP link that implements the Enterprise Extender IP side.
- This tests EE media forwarding between two HPRIP links. It does not test conversion to native LLC2 APPN.

## 1. Prepare the guests

Use copies of the private V5R4 network template; do not modify the template system. The lab used two isolated TAPs, with no bridge between them:

| Guest | TAP | Local IP | Local CP | HPRIP remote IP |
| --- | --- | --- | --- | --- |
| A | `sol6` | `10.99.4.2` | `SOLNET.SNAA` | `10.99.4.10` |
| B | `sol7` | `10.99.4.3` | `SOLNET.SNAB` | `10.99.4.11` |

The cloned guests initially had the same Ethernet MAC and IP address. Do not place both clones on a shared network while their MAC or IP identities still collide.

1. While `ETHLIN` is varied off, give B a distinct locally administered line adapter address, for example `0204AC054505`.
2. Move B's TCP/IP interface from `10.99.4.2` to `10.99.4.3` and start it.
3. Confirm A can ping B before separating the TAPs.

## 2. Configure APPN and the HPRIP controllers

Set `LCLNETID(SOLNET)`, `LCLCPNAME(SNAA)`/`(SNAB)`, and matching `LCLLOCNAME` on A/B. Enable EE with `CHGNETA ALWHPRTWR(*YES)` on each guest. Create and vary on the HPRIP controllers:

```text
CRTCTLAPPC CTLD(EETOB) LINKTYPE(*HPRIP) RMTINTNETA('10.99.4.10') LCLINTNETA('10.99.4.2') RMTNETID(SOLNET) RMTCPNAME(SNAB)  [A]
CRTCTLAPPC CTLD(EETOA) LINKTYPE(*HPRIP) RMTINTNETA('10.99.4.11') LCLINTNETA('10.99.4.3') RMTNETID(SOLNET) RMTCPNAME(SNAA)  [B]
```

Each guest also needs an APPN remote configuration list entry for the other location. A used:

```text
CRTCFGL TYPE(*APPNRMT) APPNRMTE((SNAB SOLNET *NETATR SNAB SOLNET))
```

B used the corresponding `SNAA` entry. Without it, `STRPASTHR` reported that the route to the location was not found.

## 3. Configure the host

Assign a host address to each TAP and a host route to its guest:

```sh
sudo ip addr add 10.99.4.10/32 dev sol6
sudo ip addr add 10.99.4.11/32 dev sol7
sudo ip route add 10.99.4.2/32 dev sol6 src 10.99.4.10
sudo ip route add 10.99.4.3/32 dev sol7 src 10.99.4.11
```

## 4. Run the router

The equivalent router configuration with the current `hpr_ip` label:

```toml
[[hpr_ip]]
id = "ee_a"
local_ip = "10.99.4.10"
peer_ip = "10.99.4.2"

[[hpr_ip]]
id = "ee_b"
local_ip = "10.99.4.11"
peer_ip = "10.99.4.3"

[[route]]
from = "ee_a"
to = "ee_b"
```

Start the router before varying the guest HPRIP controllers on:

```sh
snusnu-router --config ee.toml
```

The guests must treat the router-facing IPs as their EE neighbors. The relay preserves SAP bytes and UDP priority ports and uses each configured local IP as the source address on that leg.

## Result

- `STRPASTHR RMTLOCNAME(SNAB)` reached B's remote Sign On and Main Menu; `ENDPASTHR` returned A to its Main Menu.
- The isolated TAP captures contained matching XID3, TEST, and UI HPR packets on each leg.
- The router reported no warnings or errors during the session.

Packet captures stay outside this repository because application data can appear in them. The EE wire format and its limits are in [SNA over IP](sna-over-ip.md).
