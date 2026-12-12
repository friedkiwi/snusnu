// Package tn5250 implements the server side of the TN5250 protocol
// (RFC 1205, RFC 2877, RFC 4777): Telnet option negotiation, 5250 record
// framing, simple 5250 screens built by the server, input parsing and the
// 5250 Query.
//
// Screen positions are 1-based (row 1, column 1 is the top left corner), as
// in 5250 buffer addresses.
package tn5250
