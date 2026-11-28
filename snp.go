package isis

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// The offsets of a sequence numbers PDU's fields after the common header
// and the PDU length, as laid out in ISO 10589 clauses 9.10 to 9.13. A
// PSNP ends its fixed header at the source circuit ID, and a CSNP goes on
// to its range.
const (
	snpSourceIDOff        = 10
	snpSourceCircuitIDOff = 16
	csnpStartOff          = 17
	csnpEndOff            = 25
)

// A CSNP is the complete sequence numbers PDU, type 24 at Level 1 and 25
// at Level 2, described in ISO 10589 clauses 9.10 and 9.11. It summarizes
// every LSP its sender holds whose ID falls in its range, with an
// LSPEntry for each in its LSP entries TLVs, so a receiver learns which
// LSPs it lacks and which its neighbor lacks. A sender whose database
// does not fit one CSNP sends several, with adjacent ranges.
type CSNP struct {
	// Level is the level the CSNP describes, which selects its PDU type.
	// It must be exactly one of Level1 and Level2.
	Level Level

	// SourceID is the sending instance's system identifier. It must be
	// nonzero. ISO 10589 follows it on the wire with a zero circuit ID
	// octet, which AppendBinary writes and ParseCSNP requires.
	SourceID SystemID

	// Start and End are the first and last LSPID of the range the CSNP
	// describes, inclusive. Start must not exceed End, compared octet by
	// octet as on the wire. The zero LSPID and the LSPID of all ones
	// octets are both legal bounds, and a CSNP describing a whole
	// database spans them.
	Start, End LSPID

	// TLVs is the CSNP's variable length part, in wire order.
	TLVs []TLV
}

// AppendBinary implements encoding.BinaryAppender. Call it with a nil
// buffer for a standalone encoding; with a longer buffer, the PDU length
// field counts only the octets AppendBinary added.
func (c *CSNP) AppendBinary(b []byte) ([]byte, error) {
	var typ PDUType
	switch c.Level {
	case Level1:
		typ = PDUL1CompleteSequence
	case Level2:
		typ = PDUL2CompleteSequence
	default:
		return nil, fmt.Errorf("isis: CSNP level %d is neither Level 1 nor Level 2", uint8(c.Level))
	}

	if c.SourceID == (SystemID{}) {
		return nil, errors.New("isis: CSNP source system ID must be nonzero")
	}

	if err := checkRange(c.Start, c.End); err != nil {
		return nil, err
	}

	start := len(b)

	b, err := Header{Type: typ}.AppendBinary(b)
	if err != nil {
		return nil, err
	}

	// The PDU length is not known until the TLVs are encoded, so its two
	// octets are reserved and filled in below.
	b = append(b, 0, 0)
	b = append(b, c.SourceID[:]...)
	b = append(b, 0)

	if b, err = c.Start.AppendBinary(b); err != nil {
		return nil, err
	}

	if b, err = c.End.AppendBinary(b); err != nil {
		return nil, err
	}

	for _, t := range c.TLVs {
		if b, err = t.AppendBinary(b); err != nil {
			return nil, err
		}
	}

	n := len(b) - start
	if n > math.MaxUint16 {
		return nil, fmt.Errorf("isis: CSNP is %d octets, over the wire's %d", n, math.MaxUint16)
	}

	binary.BigEndian.PutUint16(b[start+headerLen:], uint16(n))
	return b, nil
}

// ParseCSNP parses a complete sequence numbers PDU of either level from
// b, which must begin with exactly one whole PDU, as received from the
// link. Octets past the PDU length field are ignored, as they are by
// ParsePointToPointHello.
//
// The source circuit ID octet must be zero, and a range whose start
// exceeds its end is an error. Every octet of the variable length part
// must belong to a TLV, and their values alias b. A TLV this package does
// not model is returned like any other, since RFC 8918 section 3.1
// requires it be ignored rather than reject the CSNP.
func ParseCSNP(b []byte) (*CSNP, error) {
	hdr, err := ParseHeader(b)
	if err != nil {
		return nil, err
	}

	c := new(CSNP)
	switch hdr.Type {
	case PDUL1CompleteSequence:
		c.Level = Level1
	case PDUL2CompleteSequence:
		c.Level = Level2
	default:
		return nil, fmt.Errorf("isis: PDU is a %s, not a complete sequence numbers PDU", hdr.Type)
	}

	n, err := pduLength(hdr.Type, b)
	if err != nil {
		return nil, err
	}

	b = b[:n]

	c.SourceID = SystemID(b[snpSourceIDOff:snpSourceCircuitIDOff])
	if c.SourceID == (SystemID{}) {
		return nil, errors.New("isis: CSNP source system ID must be nonzero")
	}

	if id := b[snpSourceCircuitIDOff]; id != 0 {
		return nil, fmt.Errorf("isis: CSNP source circuit ID is %d, not zero", id)
	}

	if c.Start, err = ParseLSPID(b[csnpStartOff:csnpEndOff]); err != nil {
		return nil, err
	}

	if c.End, err = ParseLSPID(b[csnpEndOff : csnpEndOff+lspIDLen]); err != nil {
		return nil, err
	}

	if err := checkRange(c.Start, c.End); err != nil {
		return nil, err
	}

	if c.TLVs, err = parseTLVs(b[hdr.Type.fixedHeaderLen():]); err != nil {
		return nil, err
	}

	return c, nil
}

// checkRange reports an error if a CSNP's range starts after it ends.
func checkRange(start, end LSPID) error {
	if start.Compare(end) > 0 {
		return fmt.Errorf("isis: CSNP range starts at %s, after its end %s", start, end)
	}

	return nil
}

// A PSNP is the partial sequence numbers PDU, type 26 at Level 1 and 27
// at Level 2, described in ISO 10589 clauses 9.12 and 9.13. Its LSP
// entries TLVs list particular LSPs: on a point to point Circuit, it
// acknowledges the LSPs a neighbor flooded and requests the ones a CSNP
// showed the sender lacks.
type PSNP struct {
	// Level is the level the PSNP belongs to, which selects its PDU type.
	// It must be exactly one of Level1 and Level2.
	Level Level

	// SourceID is the sending instance's system identifier. It must be
	// nonzero.
	SourceID SystemID

	// SourceCircuitID is the octet which follows SourceID on the wire.
	// ISO 10589 sets it to zero, but a sender may put its own identifier
	// for the sending circuit there instead. It means nothing to a
	// receiver, so every value parses and re-encodes unchanged.
	SourceCircuitID uint8

	// TLVs is the PSNP's variable length part, in wire order.
	TLVs []TLV
}

// AppendBinary implements encoding.BinaryAppender. Call it with a nil
// buffer for a standalone encoding; with a longer buffer, the PDU length
// field counts only the octets AppendBinary added.
func (p *PSNP) AppendBinary(b []byte) ([]byte, error) {
	var typ PDUType
	switch p.Level {
	case Level1:
		typ = PDUL1PartialSequence
	case Level2:
		typ = PDUL2PartialSequence
	default:
		return nil, fmt.Errorf("isis: PSNP level %d is neither Level 1 nor Level 2", uint8(p.Level))
	}

	if p.SourceID == (SystemID{}) {
		return nil, errors.New("isis: PSNP source system ID must be nonzero")
	}

	start := len(b)

	b, err := Header{Type: typ}.AppendBinary(b)
	if err != nil {
		return nil, err
	}

	// The PDU length is not known until the TLVs are encoded, so its two
	// octets are reserved and filled in below.
	b = append(b, 0, 0)
	b = append(b, p.SourceID[:]...)
	b = append(b, p.SourceCircuitID)

	for _, t := range p.TLVs {
		if b, err = t.AppendBinary(b); err != nil {
			return nil, err
		}
	}

	n := len(b) - start
	if n > math.MaxUint16 {
		return nil, fmt.Errorf("isis: PSNP is %d octets, over the wire's %d", n, math.MaxUint16)
	}

	binary.BigEndian.PutUint16(b[start+headerLen:], uint16(n))
	return b, nil
}

// ParsePSNP parses a partial sequence numbers PDU of either level from b,
// which must begin with exactly one whole PDU, as received from the link.
// Octets past the PDU length field are ignored, as they are by
// ParsePointToPointHello.
//
// Every octet of the variable length part must belong to a TLV, and their
// values alias b. A TLV this package does not model is returned like any
// other, since RFC 8918 section 3.1 requires it be ignored rather than
// reject the PSNP.
func ParsePSNP(b []byte) (*PSNP, error) {
	hdr, err := ParseHeader(b)
	if err != nil {
		return nil, err
	}

	p := new(PSNP)
	switch hdr.Type {
	case PDUL1PartialSequence:
		p.Level = Level1
	case PDUL2PartialSequence:
		p.Level = Level2
	default:
		return nil, fmt.Errorf("isis: PDU is a %s, not a partial sequence numbers PDU", hdr.Type)
	}

	n, err := pduLength(hdr.Type, b)
	if err != nil {
		return nil, err
	}

	b = b[:n]

	p.SourceID = SystemID(b[snpSourceIDOff:snpSourceCircuitIDOff])
	if p.SourceID == (SystemID{}) {
		return nil, errors.New("isis: PSNP source system ID must be nonzero")
	}

	p.SourceCircuitID = b[snpSourceCircuitIDOff]

	if p.TLVs, err = parseTLVs(b[hdr.Type.fixedHeaderLen():]); err != nil {
		return nil, err
	}

	return p, nil
}
