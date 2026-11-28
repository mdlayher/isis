package isis

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// ErrChecksum reports a received link state PDU whose checksum does not
// verify: an LSP damaged since its originator encoded it, as opposed to
// one which is malformed. ParseLSP returns an error wrapping it.
var ErrChecksum = errors.New("isis: LSP checksum does not verify")

// An ISType is the IS type field of a link state PDU: the kind of system
// which originated it, as assigned in ISO 10589 clause 9.8. It occupies
// two bits. Unlike a LevelSet, the value 3 names a Level 2 system and 2
// is unused, so an ISType is not a set of Levels.
type ISType uint8

// The IS types. Zero and 2 are unused.
const (
	ISTypeLevel1 ISType = 1
	ISTypeLevel2 ISType = 3
)

// String returns the name of an ISType.
func (t ISType) String() string {
	switch t {
	case ISTypeLevel1:
		return "Level 1"
	case ISTypeLevel2:
		return "Level 2"
	default:
		return fmt.Sprintf("unused(%d)", uint8(t))
	}
}

// LSPFlags is the flags octet of a link state PDU, described in ISO
// 10589 clause 9.8. The six high bits are flags, named by the LSPFlags
// constants and tested with Has. The two low bits are the ISType, read
// with ISType and replaced with WithISType. Every octet is a valid
// LSPFlags, so every flags octet parses and re-encodes unchanged.
type LSPFlags uint8

// The flags of LSPFlags, from the high bit down.
const (
	// LSPPartitionRepair reports that the originator supports partition
	// repair.
	LSPPartitionRepair LSPFlags = 0x80

	// LSPAttachedError, LSPAttachedExpense, LSPAttachedDelay, and
	// LSPAttachedDefault report that the originator, a Level 2 system,
	// reaches other areas by the error, expense, delay, or default metric
	// respectively.
	LSPAttachedError, LSPAttachedExpense, LSPAttachedDelay, LSPAttachedDefault LSPFlags = 0x40, 0x20, 0x10, 0x08

	// LSPOverload reports that the originator's link state database is
	// incomplete, so it must not be used for transit.
	LSPOverload LSPFlags = 0x04
)

// lspISTypeMask selects the ISType bits of an LSPFlags.
const lspISTypeMask LSPFlags = 0x03

// Has reports whether f sets every bit of flag.
func (f LSPFlags) Has(flag LSPFlags) bool { return f&flag == flag }

// ISType returns the IS type f carries. It may be one of the unused
// values, which a receiver applies its own policy to.
func (f LSPFlags) ISType() ISType { return ISType(f & lspISTypeMask) }

// WithISType returns f with its IS type replaced by t. Only the two low
// bits of t are used.
func (f LSPFlags) WithISType(t ISType) LSPFlags {
	return f&^lspISTypeMask | LSPFlags(t)&lspISTypeMask
}

// String returns the names of the flags f sets, high bit first, then its
// IS type, separated by "|", as in "overload|IS type Level 2".
func (f LSPFlags) String() string {
	var names []string
	for _, flag := range []struct {
		f    LSPFlags
		name string
	}{
		{LSPPartitionRepair, "partition repair"},
		{LSPAttachedError, "attached error"},
		{LSPAttachedExpense, "attached expense"},
		{LSPAttachedDelay, "attached delay"},
		{LSPAttachedDefault, "attached default"},
		{LSPOverload, "overload"},
	} {
		if f.Has(flag.f) {
			names = append(names, flag.name)
		}
	}

	names = append(names, "IS type "+f.ISType().String())
	return strings.Join(names, "|")
}

// An LSP is the link state PDU, type 18 at Level 1 and 20 at Level 2,
// described in ISO 10589 clauses 9.8 and 9.9. An instance originates its
// own to describe itself and floods every other instance's unchanged.
//
// Parsing and appending is not guaranteed to reproduce the octets
// received, so an LSP relayed to a neighbor must go out as the octets it
// arrived in.
type LSP struct {
	// Level is the level the LSP belongs to, which selects its PDU type.
	// It must be exactly one of Level1 and Level2.
	Level Level

	// RemainingLifetime is how long the LSP stays valid. The wire carries
	// whole seconds in 16 bits, so it must be a whole number of seconds
	// from 0 to 65535. Zero is a purge.
	RemainingLifetime time.Duration

	// ID identifies the LSP. Its SystemID must be nonzero.
	ID LSPID

	// SequenceNumber orders the versions of the LSP its originator has
	// issued.
	SequenceNumber uint32

	// Checksum is the ISO 10589 clause 7.3.11 Fletcher checksum of the
	// LSP from its ID to its end. ParseLSP reports the value on the wire.
	// AppendBinary computes it and ignores this field, except for a purge,
	// which it writes with this field's value as given, since RFC 5304
	// section 2 and RFC 6232 allow a purge to carry a zero checksum.
	Checksum uint16

	// Flags is the LSP's flags octet: the partition repair, attached, and
	// overload flags, and the IS type.
	Flags LSPFlags

	// TLVs is the LSP's variable length part, in wire order.
	TLVs []TLV
}

// AppendBinary implements encoding.BinaryAppender. Call it with a nil
// buffer for a standalone encoding; with a longer buffer, the PDU length
// field and the checksum cover only the octets AppendBinary added.
func (l *LSP) AppendBinary(b []byte) ([]byte, error) {
	var typ PDUType
	switch l.Level {
	case Level1:
		typ = PDUL1LinkState
	case Level2:
		typ = PDUL2LinkState
	default:
		return nil, fmt.Errorf("isis: LSP level %d is neither Level 1 nor Level 2", uint8(l.Level))
	}

	if l.RemainingLifetime < 0 || l.RemainingLifetime%time.Second != 0 || l.RemainingLifetime/time.Second > math.MaxUint16 {
		return nil, fmt.Errorf("isis: remaining lifetime must be 0 to %d whole seconds: %s", math.MaxUint16, l.RemainingLifetime)
	}

	if l.ID.SystemID == (SystemID{}) {
		return nil, errors.New("isis: LSP ID system ID must be nonzero")
	}

	start := len(b)

	b, err := Header{Type: typ}.AppendBinary(b)
	if err != nil {
		return nil, err
	}

	// The PDU length and the checksum are not known until the TLVs are
	// encoded, so their octets are reserved and filled in below.
	b = append(b, 0, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(l.RemainingLifetime/time.Second))
	if b, err = l.ID.AppendBinary(b); err != nil {
		return nil, err
	}

	b = binary.BigEndian.AppendUint32(b, l.SequenceNumber)
	b = append(b, 0, 0, uint8(l.Flags))

	for _, t := range l.TLVs {
		if b, err = t.AppendBinary(b); err != nil {
			return nil, err
		}
	}

	n := len(b) - start
	if n > math.MaxUint16 {
		return nil, fmt.Errorf("isis: LSP is %d octets, over the wire's %d", n, math.MaxUint16)
	}

	pdu := b[start:]
	binary.BigEndian.PutUint16(pdu[headerLen:], uint16(n))

	sum := l.Checksum
	if l.RemainingLifetime != 0 {
		sum = fletcherSum(pdu[lspIDOff:], lspChecksumOff-lspIDOff)
	}

	binary.BigEndian.PutUint16(pdu[lspChecksumOff:], sum)
	return b, nil
}

// ParseLSP parses a link state PDU of either level from b, which must
// begin with exactly one whole PDU, as received from the link. Octets past
// the PDU length field are ignored, as they are by
// ParsePointToPointHello.
//
// An LSP with a nonzero remaining lifetime must carry a checksum which
// verifies, and one which does not is an error wrapping ErrChecksum. The
// checksum covers every octet the PDU length field claims after the
// remaining lifetime, so it is checked before any of them is interpreted
// and damage to any of them reports as ErrChecksum. A checksum with a
// zero octet never verifies, including the zero checksum ISO 8473 reads
// as none computed, since ISO 10589 requires every LSP to carry one. A
// purge's checksum is not verified.
//
// Every octet of the variable length part must belong to a TLV, and their
// values alias b. A TLV this package does not model is returned like any
// other, since RFC 8918 section 3.1 requires it be ignored rather than
// reject the LSP.
func ParseLSP(b []byte) (*LSP, error) {
	hdr, err := ParseHeader(b)
	if err != nil {
		return nil, err
	}

	l := new(LSP)
	switch hdr.Type {
	case PDUL1LinkState:
		l.Level = Level1
	case PDUL2LinkState:
		l.Level = Level2
	default:
		return nil, fmt.Errorf("isis: PDU is a %s, not a link state PDU", hdr.Type)
	}

	n, err := pduLength(hdr.Type, b)
	if err != nil {
		return nil, err
	}

	b = b[:n]

	l.RemainingLifetime = time.Duration(binary.BigEndian.Uint16(b[lspRemainingLifetimeOff:])) * time.Second
	l.Checksum = binary.BigEndian.Uint16(b[lspChecksumOff:])

	// The ID is read ahead of the checksum so a checksum error can name
	// it.
	if l.ID, err = ParseLSPID(b[lspIDOff : lspIDOff+lspIDLen]); err != nil {
		return nil, err
	}

	if l.RemainingLifetime != 0 && !fletcherValid(b[lspIDOff:], lspChecksumOff-lspIDOff) {
		return nil, fmt.Errorf("%w: %s carries %#04x", ErrChecksum, l.ID, l.Checksum)
	}

	if l.ID.SystemID == (SystemID{}) {
		return nil, errors.New("isis: LSP ID system ID must be nonzero")
	}

	l.SequenceNumber = binary.BigEndian.Uint32(b[lspSequenceNumberOff:])
	l.Flags = LSPFlags(b[lspFlagsOff])

	// The first walk validates and counts, so the slice is allocated once.
	// An LSP without TLVs leaves it nil.
	tlvs := b[hdr.Type.fixedHeaderLen():]

	var count int
	for _, err := range TLVs(tlvs) {
		if err != nil {
			return nil, err
		}

		count++
	}

	if count > 0 {
		l.TLVs = make([]TLV, 0, count)
		for tlv := range TLVs(tlvs) {
			l.TLVs = append(l.TLVs, tlv)
		}
	}

	return l, nil
}

// fletcherSum returns the ISO 8473 Fletcher checksum of b which, written
// as two octets at off, makes b verify with fletcherValid. The two octets
// at off are taken as zero, whatever they hold. ISO 10589 clause 7.3.11
// checksums an LSP from its ID to its end with this algorithm, the
// checksum field inside that range.
//
// Neither octet of the result is ever zero: a zero octet is written as
// 255, its equal modulo 255, so a computed checksum is never zero and a
// zero checksum always means none was computed.
func fletcherSum(b []byte, off int) uint16 {
	c0, c1 := fletcherSums(b, off)

	// ISO 8473 counts positions from one, so the checksum's first octet
	// is at off+1 of len(b).
	n := len(b) - (off + 1)
	x := mod255(int64(n)*c0 - c1)
	y := mod255(c1 - int64(n+1)*c0)

	return uint16(x)<<8 | uint16(y)
}

// fletcherValid reports whether b, with its checksum the two octets at
// off, verifies under the ISO 8473 Fletcher checksum. A checksum with a
// zero octet is invalid, since a computed octet is never zero. That
// includes two zero octets, which ISO 8473 Annex C.4 reads as no checksum
// at all but which ISO 10589 gives an LSP no way to send. Any other
// checksum is valid when both running sums are zero modulo 255.
func fletcherValid(b []byte, off int) bool {
	if b[off] == 0 || b[off+1] == 0 {
		return false
	}

	c0, c1 := fletcherSums(b, -1)
	return c0%255 == 0 && c1%255 == 0
}

// fletcherSums returns the two running sums of the Fletcher checksum over
// b, skipping the two octets at skip when it is not negative, and not yet
// reduced modulo 255. A PDU holds at most 65535 octets, so c1 stays under
// 255 times 65535 squared, well within an int64.
func fletcherSums(b []byte, skip int) (c0, c1 int64) {
	for i, o := range b {
		if skip >= 0 && (i == skip || i == skip+1) {
			o = 0
		}

		c0 += int64(o)
		c1 += c0
	}

	return c0, c1
}

// mod255 returns v modulo 255 in the range 1 to 255, which is how ISO
// 8473 writes each octet of a checksum.
func mod255(v int64) int64 {
	v %= 255
	if v <= 0 {
		v += 255
	}

	return v
}
