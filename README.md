# isis [![Test Status](https://github.com/mdlayher/isis/workflows/Test/badge.svg)](https://github.com/mdlayher/isis/actions) [![Go Reference](https://pkg.go.dev/badge/github.com/mdlayher/isis.svg)](https://pkg.go.dev/github.com/mdlayher/isis)

Package `isis` implements the Intermediate System to Intermediate System
(IS-IS) routing protocol, as described in ISO/IEC 10589,
[RFC 1195](https://www.rfc-editor.org/rfc/rfc1195), and related RFCs: a
link-state interior gateway protocol running directly over the data link,
independent of IP. MIT Licensed.

The package is built in layers. Each layer is usable without the ones above
it:

- The codec: the common `Header`, the `PointToPointHello`, the `LSP` with its
  Fletcher checksum and `ErrChecksum` for one which does not verify, the
  sequence numbers PDUs `CSNP` and `PSNP` with the `LSPEntry` values their
  `LSPEntriesTLV` carries, the `TLVs` walk, and the typed TLV constructors
  and parsers, such as `AreaAddressesTLV` and `TLV.AreaAddresses`, with their
  binary encoding.
- `Transport` carries PDUs between one Circuit and the link it attaches to,
  with `ErrDropped` for a frame an implementation discards or a read its
  link going down interrupts. `ListenEthernet` opens the Ethernet
  implementation.
- `Circuit` runs one system's attachment to a link over its `Transport`,
  sending hellos and reporting every PDU in both directions to
  `CircuitConfig.OnPDU`. It forms one adjacency with its neighbor through
  the [RFC 5303](https://www.rfc-editor.org/rfc/rfc5303) three way handshake
  and reports its state changes to `CircuitConfig.OnAdjacency`. With
  `CircuitConfig.Auth` set, it signs its hellos and verifies every hello it
  receives with the [RFC 5304](https://www.rfc-editor.org/rfc/rfc5304)
  HMAC-MD5 authentication TLV. A caller's liveness check reports through
  `Circuit.SetUsable`, and an unusable neighbor takes the adjacency Down.
- `Instance` runs one system's Circuits on one goroutine, every one sharing
  its `Identity`. `Instance.AddCircuit` requires each Circuit's levels to
  fall within the Instance's and its circuit IDs and `Transport` to be
  unique among them. One Circuit's Transport failure ends the Instance. It
  holds a link state database for each level it runs, which its Circuits
  share: each stores the LSPs its Up neighbor floods, acknowledges them in
  PSNPs, and requests the LSPs a neighbor's sequence numbers PDUs show the
  database lacks, so the database converges with every neighbor's. The
  database ages each LSP out on its remaining lifetime, and
  `Instance.LSDB` returns a copy of it. The Instance originates no LSP,
  passes none on between Circuits, and sends no CSNP.

## Scope

There is no daemon, and the package computes no routes on its own. A caller
owns the forwarding table, liveness, and policy, and gates them on the
adjacency events a `Circuit` reports.

## Platform support

The codec, `Transport`, `Circuit`, and `Instance` layers are portable Go.
`ListenEthernet`, the Ethernet packet socket, is only supported on Linux;
elsewhere, it returns an error which wraps `errors.ErrUnsupported`.

## Testing

The package is tested against the standards, against itself, and against
another implementation:

- Codec tests encode and parse a hello assembled octet by octet from
  ISO 10589 and the RFCs defining its TLVs, requiring a byte-for-byte round
  trip, and decode an LSP captured from FRRouting, verifying its checksum,
  and a CSNP and a PSNP captured from FRRouting, re-encoding each byte for
  byte. The PSNP is FRRouting's request for an LSP that a CSNP built by this
  package described.
- Fuzz targets cover hello, LSP, CSNP, and PSNP parsing, the TLV walk, the
  typed TLV parsers, and the HMAC-MD5 digest.
- `Transport` conformance tests run against an in-memory link, and the
  Ethernet packet filter runs in a software BPF machine.
- An interoperability suite behind the `interop` build tag runs FRRouting's
  isisd as an oracle in unprivileged network namespaces through
  `github.com/mdlayher/frrtest`, and the nix dev shell supplies FRR. Beside
  the adjacency, it proves an `Instance` takes in FRRouting's LSPs: its
  database comes to match FRRouting's own, LSP for LSP, by sequence number
  and checksum, FRRouting stops resending an LSP once the `Instance`
  acknowledges it, and a change to FRRouting's LSP reaches the database at
  its new sequence number.
