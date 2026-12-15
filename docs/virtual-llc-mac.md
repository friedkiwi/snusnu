# Managed virtual MACs for LLC targets

This page covers how the concentrator assigns virtual LLC target MACs to CPs and how routers use them. An OS/400 LAN APPC controller that initiates a connection sends its first XID to its `ADPTADR` remote adapter address. Snusnu presents a stable **virtual target MAC** on that guest's local LAN and maps the MAC/SAP to a network-qualified CP route.

- The target may be behind another LLC link, AnyNet, or Enterprise Extender. The remote IP peer does not need an Ethernet MAC.
- An answering controller can learn an incoming address through automatic controller creation, so not every SNA endpoint needs a configured virtual MAC.

See IBM's [LAN, Frame-Relay and ATM Support guide](https://public.dhe.ibm.com/systems/power/docs/systemi/v5r4/en_US/sc415404.pdf), chapter 2.

## Allocation boundary

The concentrator assigns one stable virtual LLC target MAC when a CP is first advertised, within two limits per owner:

| Limit | Variable |
| --- | --- |
| At most 64 addresses in total, retired ones included | `SNUSNU_MANAGED_CP_LIMIT` |
| At most 16 new addresses in any hour | `SNUSNU_MANAGED_CP_ALLOCATIONS_PER_HOUR` |

- A CP advertised beyond a limit is still routed but has no managed MAC, and the router log says so. It receives an address on a later advertisement once the limit allows.
- Advertising a CP whose address was retired or disabled leaves the address as it is.
- LUs hosted by that CP use its link address; they do not get one MAC each.
- The MAC is a local data-link alias, not the SNA identity of a CP/LU.
- An MPTN/TCP62 peer has an IP endpoint and needs no Ethernet MAC of its own. The allocated CP MAC is used only where an LLC guest addresses that CP.

## Address book

- Assignments live in a durable server-owned address-book table, keyed by the owning user and qualified CP name, with a unique MAC constraint.
- A CP may move between Rust routers without changing the address configured in OS/400.
- A live route advertisement or `route_id` is transient and does not own the lease.
- If several routers advertise the same CP, routing preference and authorization decide the active path. The address book does not allocate a new MAC per advertisement.
- Users and routers cannot select, disable, override or retire these addresses.

## Address pool

- User CP pool: `02:53:4E:00:00:01` through `02:53:4E:FF:FF:FE`, allocating a unique 24-bit suffix transactionally.
- `02:53:4E:FF:FF:FF` is reserved for the concentrator's `SNUSNU.SVC` CP.
- First octet `02` is locally administered and unicast.
- Call `02:53:4E` a **snusnu local MAC prefix**, not an IEEE-assigned OUI. It is unique only within this concentrator's administrative domain; an unrelated deployment could use the same prefix. [IEEE's EUI/OUI guidelines](https://standards-support.ieee.org/hc/en-us/articles/4888705676564-Guidelines-for-Use-of-Extended-Unique-Identifier-EUI-Organizationally-Unique-Identifier-OUI-and-Company-ID-CID) and [RFC 9542](https://www.rfc-editor.org/rfc/rfc9542.html) distinguish local addresses from registered OUIs.

## Retirement

- Offline or withdrawn routes keep their assignment.
- Deleting an address-book CP retires and tombstones the MAC. Do not reuse it automatically after a timer: an old OS/400 `ADPTADR` can stay configured indefinitely and would then connect to a different CP.
- The pool has about 16.7 million values, so permanent retirement is practical. If reclamation becomes necessary, require an explicit administrative action after old controller configurations are cleared.

## Directory and admin view

- The global directory shows the assigned MAC and SAP `04` for a CP and for each LU that uses its hosting CP, and keeps the hosting-CP relationship.
- Administrators have a read-only allocation view with the twelve-hex-digit `ADPTADR` form and advertising routers.
- Ordinary users have no MAC-management page. The user still configures the directory address in OS/400; publishing it does not modify the guest controller.

## Distribution to routers

Go pushes the CP-to-virtual-MAC binding to every authorized router, alongside or after the server-stamped reachability snapshot.

- Another owner's CP: bound while that owner has a live router the recipient may reach.
- A binding of another owner can have no live route candidates. This lets a dialout LLC peer start XID discovery before that CP is online; circuit OPEN still requires a live route.
- The recipient owner's own CP: bound only while another of the owner's routers advertises it and the recipient does not. Two guests of one account on different routers reach each other this way. A router never presents its own guest at a managed MAC.
- Sessions that an APPN end node routes through `SNUSNU.SVC` (an EE peer, or an LLC guest on its association with `SNUSNU.SVC`) reach the destination guest from `SNUSNU.SVC`, not from the origin's managed MAC.
- Large binding sets are sent as a multi-part revision; see [WebSocket protocol](websocket-protocol.md).
- The Rust publisher's `RouteSnapshot` stays MAC-free, so a client cannot claim a managed address by advertising a CP. The downstream schema carries bindings in the server-owned `ManagedCpBindingSnapshot` message.
- Each `[[llc]]` keeps its required `guest_mac`. A concentrator-backed route normally omits `[[route]] proxy_mac` and waits for the managed binding before accepting or transmitting LLC frames.
- For an LLC-to-LLC route, each port uses the opposite peer's `guest_mac` by default. Other LLC-facing routes need a route-owned `proxy_mac` when no managed binding exists.

## Router validation

The Rust router accepts server-issued assignments only over its WebSocket connection. It validates local/unicast bits, managed prefix and local-LAN uniqueness, and maps the assigned MAC to the target CP.

- An explicitly configured managed-prefix `[[route]] proxy_mac` on a concentrator-backed route is provisional and can be replaced while LLC is disconnected.
- A standalone LLC proxy address is never replaced by a server binding.
- Check the prefix **only for managed virtual addresses**. Guest hardware MACs and standalone local LLC routes can legitimately differ.
- Prefix checks are configuration validation, not concentrator authentication; a rogue server could invent the same prefix. Authenticate a WSS server with TLS certificate/hostname validation, plus a private trust root or pin if the deployment needs one. [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html) specifies TLS service-identity checks.

## Lab note

The two-V4R4 WebSocket interoperability run used configured guest `ADPTADR` values `02:00:35:27:23:01` and `02:00:35:27:23:02`. Managed aliases are an additional address-book feature and did not block that test.
