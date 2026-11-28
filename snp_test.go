package isis_test

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/mdlayher/isis"
)

func TestCSNPRoundTrip(t *testing.T) {
	t.Parallel()

	c := csnpFixture(t)

	b, err := c.AppendBinary(nil)
	if err != nil {
		t.Fatalf("failed to append CSNP: %v", err)
	}

	got, err := isis.ParseCSNP(b)
	if err != nil {
		t.Fatalf("failed to parse CSNP: %v", err)
	}

	if d := diff(t, c, got); d != "" {
		t.Fatalf("unexpected CSNP (-want +got):\n%s", d)
	}

	// A caller may reuse one marshal buffer, so the PDU length must count
	// only the octets this call appended.
	buf, err := c.AppendBinary([]byte{0xde, 0xad})
	if err != nil {
		t.Fatalf("failed to append CSNP to a buffer: %v", err)
	}

	if d := diff(t, b, buf[2:]); d != "" {
		t.Fatalf("unexpected CSNP bytes after a prefix (-want +got):\n%s", d)
	}
}

func TestCSNPRangeOfOneLSP(t *testing.T) {
	t.Parallel()

	// A range may start and end at one LSPID, and a CSNP may list nothing
	// in it, which tells the receiver its sender holds no such LSP.
	id := isis.LSPID{
		SystemID: isis.SystemID{0, 0, 0, 0, 0, 3},
		Fragment: 2,
	}

	c := &isis.CSNP{
		Level:    isis.Level1,
		SourceID: isis.SystemID{0, 0, 0, 0, 0, 1},
		Start:    id,
		End:      id,
	}

	b, err := c.AppendBinary(nil)
	if err != nil {
		t.Fatalf("failed to append CSNP: %v", err)
	}

	got, err := isis.ParseCSNP(b)
	if err != nil {
		t.Fatalf("failed to parse CSNP: %v", err)
	}

	if d := diff(t, c, got); d != "" {
		t.Fatalf("unexpected CSNP (-want +got):\n%s", d)
	}
}

func TestParseCSNPFRR(t *testing.T) {
	t.Parallel()

	b := frrCSNP(t)

	c, err := isis.ParseCSNP(b)
	if err != nil {
		t.Fatalf("failed to parse FRR's CSNP: %v", err)
	}

	// FRR describes its whole database in one CSNP, so the range spans
	// every LSPID, and lists its one LSP.
	want := &isis.CSNP{
		Level:    isis.Level2,
		SourceID: isis.SystemID{0, 0, 0, 0, 0, 2},
		End: isis.LSPID{
			SystemID:   isis.SystemID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			Pseudonode: 0xff,
			Fragment:   0xff,
		},
		TLVs: []isis.TLV{{
			Type:  isis.TLVLSPEntries,
			Value: b[35:],
		}},
	}

	if d := diff(t, want, c); d != "" {
		t.Fatalf("unexpected CSNP (-want +got):\n%s", d)
	}

	es, err := c.TLVs[0].LSPEntries()
	if err != nil {
		t.Fatalf("failed to parse FRR's LSP entries: %v", err)
	}

	wantEntries := []isis.LSPEntry{{
		RemainingLifetime: 1154 * time.Second,
		ID: isis.LSPID{
			SystemID: isis.SystemID{0, 0, 0, 0, 0, 2},
		},
		SequenceNumber: 1,
		Checksum:       0x1d79,
	}}

	if d := diff(t, wantEntries, es); d != "" {
		t.Fatalf("unexpected LSP entries (-want +got):\n%s", d)
	}

	out, err := c.AppendBinary(nil)
	if err != nil {
		t.Fatalf("failed to append FRR's CSNP: %v", err)
	}

	if d := diff(t, b, out); d != "" {
		t.Fatalf("unexpected re-encoding of FRR's CSNP (-want +got):\n%s", d)
	}
}

func TestParseCSNPMalformed(t *testing.T) {
	t.Parallel()

	// Each case mutates FRR's CSNP.
	tests := []struct {
		name string
		mut  func(b []byte)
		err  string
	}{
		{
			name: "wrong discriminator",
			mut:  func(b []byte) { b[0] = 0x82 },
			err:  "isis: PDU discriminator is 0x82, not 0x83",
		},
		{
			// A PSNP header is shorter, so its type alone fails the length
			// indicator before it could reach the CSNP's type check.
			name: "PSNP type",
			mut:  func(b []byte) { b[4] = uint8(isis.PDUL2PartialSequence) },
			err:  "isis: a Level 2 partial sequence numbers header is 17 octets, not the 33 the length indicator claims",
		},
		{
			name: "PSNP type and length indicator",
			mut: func(b []byte) {
				b[1] = 17
				b[4] = uint8(isis.PDUL2PartialSequence)
			},
			err: "isis: PDU is a Level 2 partial sequence numbers, not a complete sequence numbers PDU",
		},
		{
			name: "PDU length past the octets received",
			mut:  func(b []byte) { binary.BigEndian.PutUint16(b[8:10], uint16(len(b)+1)) },
			err:  "isis: Level 2 complete sequence numbers PDU length 52 is outside its 33 octet header and the 51 octets received",
		},
		{
			name: "PDU length inside the header",
			mut:  func(b []byte) { binary.BigEndian.PutUint16(b[8:10], 32) },
			err:  "isis: Level 2 complete sequence numbers PDU length 32 is outside its 33 octet header and the 51 octets received",
		},
		{
			name: "zero source system ID",
			mut:  func(b []byte) { clear(b[10:16]) },
			err:  "isis: CSNP source system ID must be nonzero",
		},
		{
			// ISO 10589 clause 9.10 sends the source ID with a zero circuit
			// ID, and FRR's send_csnp always does.
			name: "nonzero source circuit ID",
			mut:  func(b []byte) { b[16] = 1 },
			err:  "isis: CSNP source circuit ID is 1, not zero",
		},
		{
			// FRR's process_snp accepts this and finds nothing in the
			// range, but no sender emits it.
			name: "range start after its end",
			mut: func(b []byte) {
				copy(b[17:25], b[25:33])
				b[32] = 0xfe
			},
			err: "isis: CSNP range starts at ffff.ffff.ffff.ff-ff, after its end ffff.ffff.ffff.ff-fe",
		},
		{
			name: "TLV overruns the PDU",
			mut:  func(b []byte) { b[34] = 0x11 },
			err:  "isis: LSP Entries declares 17 octets but 16 remain",
		},
		{
			name: "TLV header straddles the PDU end",
			mut:  func(b []byte) { binary.BigEndian.PutUint16(b[8:10], 34) },
			err:  "isis: one octet remains, too few for a TLV header",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b := frrCSNP(t)
			tt.mut(b)

			c, err := isis.ParseCSNP(b)
			if err == nil {
				t.Fatalf("expected an error, but parsed: %+v", c)
			}

			if got := err.Error(); got != tt.err {
				t.Fatalf("unexpected error: want %q, got %q", tt.err, got)
			}
		})
	}
}

func TestCSNPAppendRejects(t *testing.T) {
	t.Parallel()

	source := isis.SystemID{0, 0, 0, 0, 0, 1}

	tests := []struct {
		name string
		c    isis.CSNP
		err  string
	}{
		{
			name: "no level",
			c: isis.CSNP{
				SourceID: source,
			},
			err: "isis: CSNP level 0 is neither Level 1 nor Level 2",
		},
		{
			name: "both levels",
			c: isis.CSNP{
				Level:    isis.Level(isis.Level1And2),
				SourceID: source,
			},
			err: "isis: CSNP level 3 is neither Level 1 nor Level 2",
		},
		{
			name: "zero source system ID",
			c: isis.CSNP{
				Level: isis.Level2,
			},
			err: "isis: CSNP source system ID must be nonzero",
		},
		{
			// The fragment is the last octet compared, so a start one
			// fragment past its end is the narrowest inversion.
			name: "range start after its end",
			c: isis.CSNP{
				Level:    isis.Level2,
				SourceID: source,
				Start: isis.LSPID{
					SystemID: source,
					Fragment: 1,
				},
				End: isis.LSPID{
					SystemID: source,
				},
			},
			err: "isis: CSNP range starts at 0000.0000.0001.00-01, after its end 0000.0000.0001.00-00",
		},
		{
			name: "oversized TLV",
			c: isis.CSNP{
				Level:    isis.Level2,
				SourceID: source,
				TLVs: []isis.TLV{{
					Type:  isis.TLVPadding,
					Value: make([]byte, 256),
				}},
			},
			err: "isis: Padding value is 256 octets, over the wire's 255",
		},
		{
			name: "CSNP over the wire's 16 bit length",
			c: isis.CSNP{
				Level:    isis.Level2,
				SourceID: source,
				TLVs:     hugeTLVs(),
			},
			err: "isis: CSNP is 65825 octets, over the wire's 65535",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b, err := tt.c.AppendBinary(nil)
			if err == nil {
				t.Fatalf("expected an error, but appended: %x", b)
			}

			if got := err.Error(); got != tt.err {
				t.Fatalf("unexpected error: want %q, got %q", tt.err, got)
			}
		})
	}
}

func TestPSNPRoundTrip(t *testing.T) {
	t.Parallel()

	p := psnpFixture(t)

	b, err := p.AppendBinary(nil)
	if err != nil {
		t.Fatalf("failed to append PSNP: %v", err)
	}

	got, err := isis.ParsePSNP(b)
	if err != nil {
		t.Fatalf("failed to parse PSNP: %v", err)
	}

	if d := diff(t, p, got); d != "" {
		t.Fatalf("unexpected PSNP (-want +got):\n%s", d)
	}

	// A caller may reuse one marshal buffer, so the PDU length must count
	// only the octets this call appended.
	buf, err := p.AppendBinary([]byte{0xde, 0xad})
	if err != nil {
		t.Fatalf("failed to append PSNP to a buffer: %v", err)
	}

	if d := diff(t, b, buf[2:]); d != "" {
		t.Fatalf("unexpected PSNP bytes after a prefix (-want +got):\n%s", d)
	}
}

func TestParsePSNPFRR(t *testing.T) {
	t.Parallel()

	b := frrPSNP(t)

	p, err := isis.ParsePSNP(b)
	if err != nil {
		t.Fatalf("failed to parse FRR's PSNP: %v", err)
	}

	// FRR's send_psnp writes its circuit index after its system ID, and
	// the harness link is its first circuit, index 0.
	want := &isis.PSNP{
		Level:    isis.Level2,
		SourceID: isis.SystemID{0, 0, 0, 0, 0, 2},
		TLVs: []isis.TLV{{
			Type:  isis.TLVLSPEntries,
			Value: b[19:],
		}},
	}

	if d := diff(t, want, p); d != "" {
		t.Fatalf("unexpected PSNP (-want +got):\n%s", d)
	}

	es, err := p.TLVs[0].LSPEntries()
	if err != nil {
		t.Fatalf("failed to parse FRR's LSP entries: %v", err)
	}

	// The request for the LSP the suite's CSNP described: FRR holds no
	// such LSP, so it asks with sequence number zero, the checksum the
	// CSNP gave, and the lifetime aged by the second since.
	wantEntries := []isis.LSPEntry{{
		RemainingLifetime: 1199 * time.Second,
		ID: isis.LSPID{
			SystemID: isis.SystemID{0, 0, 0, 0, 0, 1},
		},
		Checksum: 0x1234,
	}}

	if d := diff(t, wantEntries, es); d != "" {
		t.Fatalf("unexpected LSP entries (-want +got):\n%s", d)
	}

	out, err := p.AppendBinary(nil)
	if err != nil {
		t.Fatalf("failed to append FRR's PSNP: %v", err)
	}

	if d := diff(t, b, out); d != "" {
		t.Fatalf("unexpected re-encoding of FRR's PSNP (-want +got):\n%s", d)
	}
}

func TestPSNPSourceCircuitID(t *testing.T) {
	t.Parallel()

	// FRR's send_psnp writes the index of the sending circuit, which is
	// nonzero on any circuit after a router's first, so the octet must
	// survive a parse and an append unchanged.
	b := frrPSNP(t)
	b[16] = 3

	p, err := isis.ParsePSNP(b)
	if err != nil {
		t.Fatalf("failed to parse PSNP: %v", err)
	}

	if p.SourceCircuitID != 3 {
		t.Fatalf("unexpected source circuit ID: want %d, got %d", 3, p.SourceCircuitID)
	}

	out, err := p.AppendBinary(nil)
	if err != nil {
		t.Fatalf("failed to append PSNP: %v", err)
	}

	if d := diff(t, b, out); d != "" {
		t.Fatalf("unexpected re-encoding (-want +got):\n%s", d)
	}
}

func TestParsePSNPMalformed(t *testing.T) {
	t.Parallel()

	// Each case mutates FRR's PSNP.
	tests := []struct {
		name string
		mut  func(b []byte)
		err  string
	}{
		{
			name: "wrong discriminator",
			mut:  func(b []byte) { b[0] = 0x82 },
			err:  "isis: PDU discriminator is 0x82, not 0x83",
		},
		{
			name: "CSNP type and length indicator",
			mut: func(b []byte) {
				b[1] = 33
				b[4] = uint8(isis.PDUL2CompleteSequence)
			},
			err: "isis: PDU is a Level 2 complete sequence numbers, not a partial sequence numbers PDU",
		},
		{
			name: "PDU length past the octets received",
			mut:  func(b []byte) { binary.BigEndian.PutUint16(b[8:10], uint16(len(b)+1)) },
			err:  "isis: Level 2 partial sequence numbers PDU length 36 is outside its 17 octet header and the 35 octets received",
		},
		{
			name: "PDU length inside the header",
			mut:  func(b []byte) { binary.BigEndian.PutUint16(b[8:10], 16) },
			err:  "isis: Level 2 partial sequence numbers PDU length 16 is outside its 17 octet header and the 35 octets received",
		},
		{
			name: "zero source system ID",
			mut:  func(b []byte) { clear(b[10:16]) },
			err:  "isis: PSNP source system ID must be nonzero",
		},
		{
			name: "TLV value cut short by the PDU end",
			mut:  func(b []byte) { binary.BigEndian.PutUint16(b[8:10], uint16(len(b)-1)) },
			err:  "isis: LSP Entries declares 16 octets but 15 remain",
		},
		{
			name: "TLV header straddles the PDU end",
			mut:  func(b []byte) { binary.BigEndian.PutUint16(b[8:10], 18) },
			err:  "isis: one octet remains, too few for a TLV header",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b := frrPSNP(t)
			tt.mut(b)

			p, err := isis.ParsePSNP(b)
			if err == nil {
				t.Fatalf("expected an error, but parsed: %+v", p)
			}

			if got := err.Error(); got != tt.err {
				t.Fatalf("unexpected error: want %q, got %q", tt.err, got)
			}
		})
	}
}

func TestPSNPAppendRejects(t *testing.T) {
	t.Parallel()

	source := isis.SystemID{0, 0, 0, 0, 0, 1}

	tests := []struct {
		name string
		p    isis.PSNP
		err  string
	}{
		{
			name: "no level",
			p: isis.PSNP{
				SourceID: source,
			},
			err: "isis: PSNP level 0 is neither Level 1 nor Level 2",
		},
		{
			name: "both levels",
			p: isis.PSNP{
				Level:    isis.Level(isis.Level1And2),
				SourceID: source,
			},
			err: "isis: PSNP level 3 is neither Level 1 nor Level 2",
		},
		{
			name: "zero source system ID",
			p: isis.PSNP{
				Level: isis.Level2,
			},
			err: "isis: PSNP source system ID must be nonzero",
		},
		{
			name: "oversized TLV",
			p: isis.PSNP{
				Level:    isis.Level2,
				SourceID: source,
				TLVs: []isis.TLV{{
					Type:  isis.TLVPadding,
					Value: make([]byte, 256),
				}},
			},
			err: "isis: Padding value is 256 octets, over the wire's 255",
		},
		{
			name: "PSNP over the wire's 16 bit length",
			p: isis.PSNP{
				Level:    isis.Level2,
				SourceID: source,
				TLVs:     hugeTLVs(),
			},
			err: "isis: PSNP is 65809 octets, over the wire's 65535",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b, err := tt.p.AppendBinary(nil)
			if err == nil {
				t.Fatalf("expected an error, but appended: %x", b)
			}

			if got := err.Error(); got != tt.err {
				t.Fatalf("unexpected error: want %q, got %q", tt.err, got)
			}
		})
	}
}

func FuzzParseCSNP(f *testing.F) {
	frr := frrCSNP(f)

	f.Add(frr)
	f.Add(append(bytes.Clone(frr), make([]byte, 40)...))
	f.Add(frr[:33])

	b, err := csnpFixture(f).AppendBinary(nil)
	if err != nil {
		f.Fatalf("failed to append CSNP: %v", err)
	}

	f.Add(b)

	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := isis.ParseCSNP(b)
		if err != nil {
			return
		}

		// The walk accounted for every octet of the variable length part,
		// which is the PDU length less the fixed header.
		var n int
		for _, tlv := range c.TLVs {
			n += 2 + len(tlv.Value)
		}

		if want := int(binary.BigEndian.Uint16(b[8:10])) - 33; n != want {
			t.Fatalf("TLVs account for %d octets, not the %d in the PDU", n, want)
		}

		// Encoding is stable: what parses re-encodes, and what that
		// produces parses to the same CSNP and the same bytes. The common
		// header's reserved bits, and the ID length and maximum area
		// addresses each accepted in two forms but written as zero, are
		// why this is idempotence rather than byte for byte equality with
		// b.
		b1, err := c.AppendBinary(nil)
		if err != nil {
			t.Fatalf("failed to re-append a CSNP which parsed: %v", err)
		}

		c2, err := isis.ParseCSNP(b1)
		if err != nil {
			t.Fatalf("failed to parse a CSNP this package built: %v", err)
		}

		if d := diff(t, c, c2); d != "" {
			t.Fatalf("unstable CSNP (-first +second):\n%s", d)
		}

		b2, err := c2.AppendBinary(nil)
		if err != nil {
			t.Fatalf("failed to re-append a CSNP this package built: %v", err)
		}

		// cmp compares a []byte one element at a time, which stalls the
		// fuzzer while it minimizes a large input, so bytes.Equal decides
		// and diff only reports.
		if !bytes.Equal(b1, b2) {
			t.Fatalf("unstable encoding (-first +second):\n%s", diff(t, b1, b2))
		}
	})
}

func FuzzParsePSNP(f *testing.F) {
	frr := frrPSNP(f)

	f.Add(frr)
	f.Add(append(bytes.Clone(frr), make([]byte, 40)...))
	f.Add(frr[:17])

	b, err := psnpFixture(f).AppendBinary(nil)
	if err != nil {
		f.Fatalf("failed to append PSNP: %v", err)
	}

	f.Add(b)

	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := isis.ParsePSNP(b)
		if err != nil {
			return
		}

		// The walk accounted for every octet of the variable length part,
		// which is the PDU length less the fixed header.
		var n int
		for _, tlv := range p.TLVs {
			n += 2 + len(tlv.Value)
		}

		if want := int(binary.BigEndian.Uint16(b[8:10])) - 17; n != want {
			t.Fatalf("TLVs account for %d octets, not the %d in the PDU", n, want)
		}

		// Encoding is stable, as for FuzzParseCSNP: idempotence rather
		// than byte for byte equality with b.
		b1, err := p.AppendBinary(nil)
		if err != nil {
			t.Fatalf("failed to re-append a PSNP which parsed: %v", err)
		}

		p2, err := isis.ParsePSNP(b1)
		if err != nil {
			t.Fatalf("failed to parse a PSNP this package built: %v", err)
		}

		if d := diff(t, p, p2); d != "" {
			t.Fatalf("unstable PSNP (-first +second):\n%s", d)
		}

		b2, err := p2.AppendBinary(nil)
		if err != nil {
			t.Fatalf("failed to re-append a PSNP this package built: %v", err)
		}

		// cmp compares a []byte one element at a time, which stalls the
		// fuzzer while it minimizes a large input, so bytes.Equal decides
		// and diff only reports.
		if !bytes.Equal(b1, b2) {
			t.Fatalf("unstable encoding (-first +second):\n%s", diff(t, b1, b2))
		}
	})
}

// frrCSNP returns a Level 2 CSNP captured from FRR 10.7.0 on 2026-11-28
// by the interop suite: the CSNP FRR sent once its point to point
// adjacency with this package's Circuit came up. FRR ran the suite's
// template, NET 49.0001.0000.0000.0002.00.
//
// The capture is unedited: every octet is already neutral. It spans the
// whole range from the zero LSPID to the all ones LSPID with a zero
// source circuit ID, and lists one LSP entry, FRR's own
// 0000.0000.0002.00-00 at sequence number 1, checksum 0x1d79, and 1154
// seconds of lifetime. Each call returns a fresh copy for the caller to
// mutate.
func frrCSNP(tb testing.TB) []byte {
	tb.Helper()

	return hexFixture(tb, "testdata/frr-l2-csnp.hex")
}

// frrPSNP returns a Level 2 PSNP captured from FRR 10.7.0 on 2026-11-28
// by the interop suite, which drew it by sending FRR a CSNP built with
// this package. That CSNP listed LSP 0000.0000.0001.00-00, which FRR did
// not hold, at sequence number 5, checksum 0x1234, and 1200 seconds of
// lifetime, so FRR requested it.
//
// The capture is unedited: every octet is already neutral. Its source is
// 0000.0000.0002 on FRR's circuit index 0, and its one LSP entry asks
// for 0000.0000.0001.00-00 with sequence number 0, checksum 0x1234, and
// 1199 seconds of lifetime. Each call returns a fresh copy for the
// caller to mutate.
func frrPSNP(tb testing.TB) []byte {
	tb.Helper()

	return hexFixture(tb, "testdata/frr-l2-psnp.hex")
}

// csnpFixture builds a Level 2 CSNP from 0000.0000.0001 over part of the
// LSPID space, listing two LSPs in one entries TLV with an area addresses
// TLV the receiver walks past.
func csnpFixture(tb testing.TB) *isis.CSNP {
	tb.Helper()

	return &isis.CSNP{
		Level:    isis.Level2,
		SourceID: isis.SystemID{0, 0, 0, 0, 0, 1},
		Start: isis.LSPID{
			SystemID: isis.SystemID{0, 0, 0, 0, 0, 1},
		},
		End: isis.LSPID{
			SystemID:   isis.SystemID{0, 0, 0, 0, 0, 2},
			Pseudonode: 0xff,
			Fragment:   0xff,
		},
		TLVs: []isis.TLV{lspEntriesFixture(tb), areaAddressesFixture(tb)},
	}
}

// psnpFixture builds a Level 1 PSNP from 0000.0000.0001 on its circuit 2,
// listing two LSPs in one entries TLV.
func psnpFixture(tb testing.TB) *isis.PSNP {
	tb.Helper()

	return &isis.PSNP{
		Level:           isis.Level1,
		SourceID:        isis.SystemID{0, 0, 0, 0, 0, 1},
		SourceCircuitID: 2,
		TLVs:            []isis.TLV{lspEntriesFixture(tb)},
	}
}

// lspEntriesFixture builds an LSP entries TLV describing fragment 1 of
// 0000.0000.0001 and a pseudonode LSP of 0000.0000.0002.
func lspEntriesFixture(tb testing.TB) isis.TLV {
	tb.Helper()

	tlv, err := isis.LSPEntriesTLV([]isis.LSPEntry{
		{
			RemainingLifetime: 1200 * time.Second,
			ID: isis.LSPID{
				SystemID: isis.SystemID{0, 0, 0, 0, 0, 1},
				Fragment: 1,
			},
			SequenceNumber: 7,
			Checksum:       0xbeef,
		},
		{
			RemainingLifetime: 600 * time.Second,
			ID: isis.LSPID{
				SystemID:   isis.SystemID{0, 0, 0, 0, 0, 2},
				Pseudonode: 1,
			},
			SequenceNumber: 3,
			Checksum:       0xcafe,
		},
	})
	if err != nil {
		tb.Fatalf("failed to build LSP entries TLV: %v", err)
	}

	return tlv
}

// areaAddressesFixture builds an area addresses TLV carrying 49.0001.
func areaAddressesFixture(tb testing.TB) isis.TLV {
	tb.Helper()

	area, err := isis.NewAreaAddress([]byte{0x49, 0x00, 0x01})
	if err != nil {
		tb.Fatalf("failed to build area address: %v", err)
	}

	tlv, err := isis.AreaAddressesTLV([]isis.AreaAddress{area})
	if err != nil {
		tb.Fatalf("failed to build area addresses TLV: %v", err)
	}

	return tlv
}

// hugeTLVs returns enough maximum length TLVs to carry any PDU past its
// 16 bit length.
func hugeTLVs() []isis.TLV {
	tlvs := make([]isis.TLV, 256)
	for i := range tlvs {
		tlvs[i] = isis.TLV{
			Type:  isis.TLVPadding,
			Value: make([]byte, 255),
		}
	}

	return tlvs
}
