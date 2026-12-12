# Address-aware routing and circuit credit

This page explains why each Rust router route port carries one destination today, and what has to change to route several destinations through one physical interface.

## Current model

- A `RoutePort` is one LLC association, one EE or AnyNet peer, or one WebSocket circuit.
- `Router::bind_destination` selects one address route for that port.
- `poll_source` checks that target's capacity before the ingress adapter acknowledges information.
- `release_completed` returns the target's completed frame count to that same ingress port.
- The route validator rejects two source ports sharing one target port.

These choices keep LLC ACKs and WebSocket allowance tied to one pair of queues.

The address table can hold several `(source port, address) → target port` entries, but it is not yet a packet-by-packet forwarding table. A source's selected destination is immutable after binding. Switching it while a frame is queued or awaiting an LLC ACK could credit the wrong target, and the `RoutePort` methods have no circuit key to tell those completions apart.

One narrow exception: a concentrator-assigned MAC update changes the address of an existing LLC association while keeping its target. The endpoint rejects such an update during an active LLC link.

## Routing several destinations through one interface

1. **Split logical ports.** Keep the physical socket as a shared transport, but expose a distinct logical `RoutePort` for each LLC `(interface, guest MAC, proxy MAC, SAP)` association or WebSocket circuit. The multi-LLC runtime already does this for configured peers on one interface.
2. **Resolve the destination at ingress.** Have ingress parsing return a validated destination selector with the typed unit. Resolve that selector to a **circuit port** before accepting an information frame. Unknown or ambiguous selectors must not fall back to an unrelated default route.
3. **Track state per circuit port.** Track queue slots, LLC ACKs, WebSocket allowance, busy state, and close state by circuit port. If one transport multiplexes circuits internally, its adapter must demultiplex events and completions before they reach the router. A single aggregate completion count cannot be shared across destinations.
4. **Validate one-to-one per circuit.** Validate the active route graph as one-to-one at the circuit-port level. A physical interface or WebSocket connection may serve many circuit ports. A route update that changes a circuit's target must drain or close that circuit and open a new generation before new traffic is accepted.

CP/LU exports and managed virtual MACs are control-plane identities. They choose or advertise a circuit but do not provide a data-plane credit key. The same per-circuit rule applies when LLC, AnyNet, EE, or WebSocket adapters are added to the routing graph.
