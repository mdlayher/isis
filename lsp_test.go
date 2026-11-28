package isis_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mdlayher/isis"
)

func TestLSPRoundTrip(t *testing.T) {
	t.Parallel()

	l := lspFixture(t)

	b, err := l.AppendBinary(nil)
	if err != nil {
		t.Fatalf("failed to append LSP: %v", err)
	}

	got, err := isis.ParseLSP(b)
	if err != nil {
		t.Fatalf("failed to parse LSP: %v", err)
	}

	// AppendBinary computed the checksum the fixture leaves zero, and
	// ParseLSP verified it, so the field is the only one which differs.
	want := *l
	want.Checksum = binary.BigEndian.Uint16(b[24:26])

	if d := diff(t, &want, got); d != "" {
		t.Fatalf("unexpected LSP (-want +got):\n%s", d)
	}

	// A caller may reuse one marshal buffer, so the PDU length and the
	// checksum must cover only the octets this call appended.
	buf, err := l.AppendBinary([]byte{0xde, 0xad})
	if err != nil {
		t.Fatalf("failed to append LSP to a buffer: %v", err)
	}

	if d := diff(t, b, buf[2:]); d != "" {
		t.Fatalf("unexpected LSP bytes after a prefix (-want +got):\n%s", d)
	}
}

func TestParseLSPFRR(t *testing.T) {
	t.Parallel()

	b := frrLSP(t)

	l, err := isis.ParseLSP(b)
	if err != nil {
		t.Fatalf("failed to parse FRR's LSP: %v", err)
	}

	// The fixed header, with every flag clear: FRR is a Level 2 only
	// system which is neither attached nor overloaded.
	want := isis.LSP{
		Level:             isis.Level2,
		RemainingLifetime: 1174 * time.Second,
		ID: isis.LSPID{
			SystemID: isis.SystemID{0, 0, 0, 0, 0, 2},
		},
		SequenceNumber: 2,
		Checksum:       0x3d3b,
		Flags:          isis.LSPFlags(0).WithISType(isis.ISTypeLevel2),
	}

	var types []isis.TLVType
	for _, tlv := range l.TLVs {
		types = append(types, tlv.Type)
	}

	got := *l
	got.TLVs = nil

	if d := diff(t, want, got); d != "" {
		t.Fatalf("unexpected LSP (-want +got):\n%s", d)
	}

	// FRR's TLVs in wire order. This package names neither the TE router
	// ID, code 134, nor router capability, code 242.
	wantTypes := []isis.TLVType{
		isis.TLVProtocolsSupported,
		isis.TLVAreaAddresses,
		isis.TLVDynamicHostname,
		isis.TLVType(242),
		isis.TLVType(134),
		isis.TLVExtendedISReachability,
		isis.TLVIPv4InterfaceAddresses,
		isis.TLVExtendedIPReachability,
		isis.TLVIPv6Reachability,
	}

	if d := diff(t, wantTypes, types); d != "" {
		t.Fatalf("unexpected TLV types (-want +got):\n%s", d)
	}

	// The checksum this package computes is the one FRR computed, so
	// FRR's LSP re-encodes byte for byte.
	out, err := l.AppendBinary(nil)
	if err != nil {
		t.Fatalf("failed to append FRR's LSP: %v", err)
	}

	if d := diff(t, b, out); d != "" {
		t.Fatalf("unexpected re-encoding of FRR's LSP (-want +got):\n%s", d)
	}
}

func TestParseLSPDamaged(t *testing.T) {
	t.Parallel()

	// Each case damages one thing the checksum covers. Whichever field the
	// damage lands in, it reports as ErrChecksum rather than as that
	// field being malformed.
	tests := []struct {
		name string
		mut  func(b []byte)
		err  string
	}{
		{
			name: "sequence number",
			mut:  func(b []byte) { b[23]++ },
			err:  "isis: LSP checksum does not verify: 0000.0000.0002.00-00 carries 0x3d3b",
		},
		{
			name: "checksum",
			mut:  func(b []byte) { b[25]++ },
			err:  "isis: LSP checksum does not verify: 0000.0000.0002.00-00 carries 0x3d3c",
		},
		{
			// FRR's isisd accepts a zero checksum unverified. This
			// package does not: ISO 10589 requires an LSP to carry one,
			// and no sender is known to omit it.
			name: "zero checksum",
			mut:  func(b []byte) { clear(b[24:26]) },
			err:  "isis: LSP checksum does not verify: 0000.0000.0002.00-00 carries 0x0000",
		},
		{
			name: "one zero checksum octet",
			mut:  func(b []byte) { b[25] = 0 },
			err:  "isis: LSP checksum does not verify: 0000.0000.0002.00-00 carries 0x3d00",
		},
		{
			name: "zeroed system ID",
			mut:  func(b []byte) { clear(b[12:18]) },
			err:  "isis: LSP checksum does not verify: 0000.0000.0000.00-00 carries 0x3d3b",
		},
		{
			name: "TLV length",
			mut:  func(b []byte) { b[28] = 0xff },
			err:  "isis: LSP checksum does not verify: 0000.0000.0002.00-00 carries 0x3d3b",
		},
		{
			// The last octet of 2001:db8:: in the final TLV.
			name: "TLV value",
			mut:  func(b []byte) { b[len(b)-5]++ },
			err:  "isis: LSP checksum does not verify: 0000.0000.0002.00-00 carries 0x3d3b",
		},
		{
			// The last four octets are the zeros of 2001:db8::/64. A
			// trailing zero adds nothing to either Fletcher sum, so a PDU
			// length shortened over only those still verifies, and the
			// cut must reach the 0xb8 before them to be detected.
			name: "PDU length cutting into the last TLV",
			mut:  func(b []byte) { binary.BigEndian.PutUint16(b[8:10], uint16(len(b)-5)) },
			err:  "isis: LSP checksum does not verify: 0000.0000.0002.00-00 carries 0x3d3b",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b := frrLSP(t)
			tt.mut(b)

			l, err := isis.ParseLSP(b)
			if err == nil {
				t.Fatalf("expected an error, but parsed: %+v", l)
			}

			if got := err.Error(); got != tt.err {
				t.Fatalf("unexpected error: want %q, got %q", tt.err, got)
			}

			if !errors.Is(err, isis.ErrChecksum) {
				t.Fatalf("error does not wrap %v: %v", isis.ErrChecksum, err)
			}
		})
	}
}

func TestParseLSPPurgeZeroChecksum(t *testing.T) {
	t.Parallel()

	// A purge may carry a zero checksum, which would never verify, so a
	// purge's checksum is not checked and the zero is reported as is.
	b := frrLSP(t)
	clear(b[10:12])
	clear(b[24:26])

	l, err := isis.ParseLSP(b)
	if err != nil {
		t.Fatalf("failed to parse purge: %v", err)
	}

	if l.RemainingLifetime != 0 {
		t.Fatalf("unexpected remaining lifetime: want %q, got %q", time.Duration(0), l.RemainingLifetime)
	}

	if l.Checksum != 0 {
		t.Fatalf("unexpected checksum: want %#04x, got %#04x", 0, l.Checksum)
	}
}

func TestParseLSPLifetimeAges(t *testing.T) {
	t.Parallel()

	// The checksum starts after the remaining lifetime, so an LSP ages in
	// a database or in flight without its checksum being recomputed.
	b := frrLSP(t)
	binary.BigEndian.PutUint16(b[10:12], 1)

	l, err := isis.ParseLSP(b)
	if err != nil {
		t.Fatalf("failed to parse aged LSP: %v", err)
	}

	if l.RemainingLifetime != 1*time.Second {
		t.Fatalf("unexpected remaining lifetime: want %q, got %q", 1*time.Second, l.RemainingLifetime)
	}

	if l.Checksum != 0x3d3b {
		t.Fatalf("unexpected checksum: want %#04x, got %#04x", 0x3d3b, l.Checksum)
	}
}

func TestLSPAppendPurgeChecksum(t *testing.T) {
	t.Parallel()

	// A purge is written with the Checksum it is given, whether the zero
	// of RFC 6232 or the value of the LSP being purged.
	for _, sum := range []uint16{0, 0xbeef} {
		l := lspFixture(t)
		l.RemainingLifetime = 0
		l.Checksum = sum

		b, err := l.AppendBinary(nil)
		if err != nil {
			t.Fatalf("failed to append purge: %v", err)
		}

		if got := binary.BigEndian.Uint16(b[24:26]); got != sum {
			t.Fatalf("unexpected checksum on the wire: want %#04x, got %#04x", sum, got)
		}

		got, err := isis.ParseLSP(b)
		if err != nil {
			t.Fatalf("failed to parse purge: %v", err)
		}

		if d := diff(t, l, got); d != "" {
			t.Fatalf("unexpected purge (-want +got):\n%s", d)
		}
	}
}

func TestLSPFlags(t *testing.T) {
	t.Parallel()

	// Each case is one flags octet, the flags it sets, the IS type in its
	// low bits, and its name.
	tests := []struct {
		name   string
		f      isis.LSPFlags
		set    []isis.LSPFlags
		isType isis.ISType
		str    string
	}{
		{
			name:   "FRR's Level 2 system",
			f:      0x03,
			isType: isis.ISTypeLevel2,
			str:    "IS type Level 2",
		},
		{
			name:   "an attached, overloaded Level 1 system",
			f:      0x0d,
			set:    []isis.LSPFlags{isis.LSPAttachedDefault, isis.LSPOverload},
			isType: isis.ISTypeLevel1,
			str:    "attached default|overload|IS type Level 1",
		},
		{
			name: "every flag and an unused IS type",
			f:    0xfe,
			set: []isis.LSPFlags{
				isis.LSPPartitionRepair,
				isis.LSPAttachedError,
				isis.LSPAttachedExpense,
				isis.LSPAttachedDelay,
				isis.LSPAttachedDefault,
				isis.LSPOverload,
			},
			isType: 2,
			str:    "partition repair|attached error|attached expense|attached delay|attached default|overload|IS type unused(2)",
		},
		{
			name: "zero",
			str:  "IS type unused(0)",
		},
	}

	all := []isis.LSPFlags{
		isis.LSPPartitionRepair,
		isis.LSPAttachedError,
		isis.LSPAttachedExpense,
		isis.LSPAttachedDelay,
		isis.LSPAttachedDefault,
		isis.LSPOverload,
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var set []isis.LSPFlags
			for _, flag := range all {
				if tt.f.Has(flag) {
					set = append(set, flag)
				}
			}

			if d := diff(t, tt.set, set); d != "" {
				t.Fatalf("unexpected flags set (-want +got):\n%s", d)
			}

			if got := tt.f.ISType(); got != tt.isType {
				t.Fatalf("unexpected IS type: want %q, got %q", tt.isType, got)
			}

			if got := tt.f.String(); got != tt.str {
				t.Fatalf("unexpected string: want %q, got %q", tt.str, got)
			}
		})
	}
}

func TestLSPFlagsHasEvery(t *testing.T) {
	t.Parallel()

	// Has with several flags requires all of them.
	f := isis.LSPAttachedDefault | isis.LSPOverload
	if !f.Has(isis.LSPAttachedDefault | isis.LSPOverload) {
		t.Fatalf("%q does not have both its own flags", f)
	}

	if f.Has(isis.LSPOverload | isis.LSPPartitionRepair) {
		t.Fatalf("%q has a flag it does not set", f)
	}
}

func TestLSPFlagsWithISType(t *testing.T) {
	t.Parallel()

	// Replacing the IS type keeps every flag, and bits of the ISType
	// above its two are dropped rather than spilling into the flags.
	tests := []struct {
		name string
		f    isis.LSPFlags
		t    isis.ISType
		want isis.LSPFlags
	}{
		{
			name: "Level 1 to Level 2",
			f:    isis.LSPOverload | 0x01,
			t:    isis.ISTypeLevel2,
			want: isis.LSPOverload | 0x03,
		},
		{
			name: "Level 2 to unused",
			f:    isis.LSPAttachedDefault | 0x03,
			want: isis.LSPAttachedDefault,
		},
		{
			name: "a wide ISType",
			t:    0xfe,
			want: 0x02,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tt.f.WithISType(tt.t); got != tt.want {
				t.Fatalf("unexpected flags: want %q, got %q", tt.want, got)
			}
		})
	}
}

func TestParseLSPMalformed(t *testing.T) {
	t.Parallel()

	// Each case mutates a purge of FRR's LSP. A purge's checksum is not
	// verified, so each mutation reaches the check the case is named for
	// rather than failing the checksum first.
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
			// A LAN hello header is as long as an LSP's, so the length
			// indicator matches and the PDU reaches the LSP's type check.
			name: "LAN hello type",
			mut:  func(b []byte) { b[4] = uint8(isis.PDUL1LANHello) },
			err:  "isis: PDU is a Level 1 LAN hello, not a link state PDU",
		},
		{
			name: "PDU length past the octets received",
			mut:  func(b []byte) { binary.BigEndian.PutUint16(b[8:10], uint16(len(b)+1)) },
			err:  "isis: Level 2 link state PDU length 109 is outside its 27 octet header and the 108 octets received",
		},
		{
			name: "PDU length inside the header",
			mut:  func(b []byte) { binary.BigEndian.PutUint16(b[8:10], 26) },
			err:  "isis: Level 2 link state PDU length 26 is outside its 27 octet header and the 108 octets received",
		},
		{
			name: "zero system ID",
			mut:  func(b []byte) { clear(b[12:18]) },
			err:  "isis: LSP ID system ID must be nonzero",
		},
		{
			name: "TLV overruns the PDU",
			mut:  func(b []byte) { b[28] = 0xff },
			err:  "isis: Protocols Supported declares 255 octets but 79 remain",
		},
		{
			name: "TLV value cut short by the PDU end",
			mut:  func(b []byte) { binary.BigEndian.PutUint16(b[8:10], uint16(len(b)-1)) },
			err:  "isis: IPv6 Reachability declares 14 octets but 13 remain",
		},
		{
			// The PDU ends one octet into the IPv6 reachability TLV's
			// header, the last 16 octets of the LSP.
			name: "TLV header straddles the PDU end",
			mut:  func(b []byte) { binary.BigEndian.PutUint16(b[8:10], uint16(len(b)-16+1)) },
			err:  "isis: one octet remains, too few for a TLV header",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b := frrLSP(t)
			clear(b[10:12])
			tt.mut(b)

			l, err := isis.ParseLSP(b)
			if err == nil {
				t.Fatalf("expected an error, but parsed: %+v", l)
			}

			if got := err.Error(); got != tt.err {
				t.Fatalf("unexpected error: want %q, got %q", tt.err, got)
			}
		})
	}
}

func TestLSPAppendRejects(t *testing.T) {
	t.Parallel()

	id := isis.LSPID{SystemID: isis.SystemID{0, 0, 0, 0, 0, 1}}

	// Enough maximum length TLVs to carry an LSP past its 16 bit length.
	huge := make([]isis.TLV, 256)
	for i := range huge {
		huge[i] = isis.TLV{
			Type:  isis.TLVPadding,
			Value: make([]byte, 255),
		}
	}

	tests := []struct {
		name string
		l    isis.LSP
		err  string
	}{
		{
			name: "no level",
			l: isis.LSP{
				ID: id,
			},
			err: "isis: LSP level 0 is neither Level 1 nor Level 2",
		},
		{
			name: "both levels",
			l: isis.LSP{
				Level: isis.Level(isis.Level1And2),
				ID:    id,
			},
			err: "isis: LSP level 3 is neither Level 1 nor Level 2",
		},
		{
			name: "negative remaining lifetime",
			l: isis.LSP{
				Level:             isis.Level2,
				RemainingLifetime: -1 * time.Second,
				ID:                id,
			},
			err: "isis: remaining lifetime must be 0 to 65535 whole seconds: -1s",
		},
		{
			name: "fractional remaining lifetime",
			l: isis.LSP{
				Level:             isis.Level2,
				RemainingLifetime: 1500 * time.Millisecond,
				ID:                id,
			},
			err: "isis: remaining lifetime must be 0 to 65535 whole seconds: 1.5s",
		},
		{
			name: "remaining lifetime over the wire's 16 bits",
			l: isis.LSP{
				Level:             isis.Level2,
				RemainingLifetime: 65536 * time.Second,
				ID:                id,
			},
			err: "isis: remaining lifetime must be 0 to 65535 whole seconds: 18h12m16s",
		},
		{
			name: "zero system ID",
			l: isis.LSP{
				Level: isis.Level2,
			},
			err: "isis: LSP ID system ID must be nonzero",
		},
		{
			name: "oversized TLV",
			l: isis.LSP{
				Level: isis.Level2,
				ID:    id,
				TLVs: []isis.TLV{{
					Type:  isis.TLVPadding,
					Value: make([]byte, 256),
				}},
			},
			err: "isis: Padding value is 256 octets, over the wire's 255",
		},
		{
			name: "LSP over the wire's 16 bit length",
			l: isis.LSP{
				Level: isis.Level2,
				ID:    id,
				TLVs:  huge,
			},
			err: "isis: LSP is 65819 octets, over the wire's 65535",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b, err := tt.l.AppendBinary(nil)
			if err == nil {
				t.Fatalf("expected an error, but appended: %x", b)
			}

			if got := err.Error(); got != tt.err {
				t.Fatalf("unexpected error: want %q, got %q", tt.err, got)
			}
		})
	}
}

func TestISTypeString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		t    isis.ISType
		want string
	}{
		{
			name: "Level 1",
			t:    isis.ISTypeLevel1,
			want: "Level 1",
		},
		{
			name: "Level 2",
			t:    isis.ISTypeLevel2,
			want: "Level 2",
		},
		{
			name: "unused",
			t:    2,
			want: "unused(2)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tt.t.String(); got != tt.want {
				t.Fatalf("unexpected string: want %q, got %q", tt.want, got)
			}
		})
	}
}

func FuzzParseLSP(f *testing.F) {
	frr := frrLSP(f)
	purge := bytes.Clone(frr)
	clear(purge[10:12])

	f.Add(frr)
	f.Add(purge)
	f.Add(append(bytes.Clone(frr), make([]byte, 40)...))
	f.Add(frr[:27])

	b, err := lspFixture(f).AppendBinary(nil)
	if err != nil {
		f.Fatalf("failed to append LSP: %v", err)
	}

	f.Add(b)

	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := isis.ParseLSP(b)
		if err != nil {
			return
		}

		// The walk accounted for every octet of the variable length part,
		// which is the PDU length less the fixed header.
		var n int
		for _, tlv := range l.TLVs {
			n += 2 + len(tlv.Value)
		}

		if want := int(binary.BigEndian.Uint16(b[8:10])) - 27; n != want {
			t.Fatalf("TLVs account for %d octets, not the %d in the PDU", n, want)
		}

		// Encoding is stable: what parses re-encodes, and what that
		// produces parses to the same LSP and the same bytes. The common
		// header's reserved bits, and the ID length and maximum area
		// addresses each accepted in two forms but written as zero, are
		// why this is idempotence rather than byte for byte equality with
		// b.
		b1, err := l.AppendBinary(nil)
		if err != nil {
			t.Fatalf("failed to re-append an LSP which parsed: %v", err)
		}

		l2, err := isis.ParseLSP(b1)
		if err != nil {
			t.Fatalf("failed to parse an LSP this package built: %v", err)
		}

		// A live LSP's checksum verified, and with no zero octet only one
		// value does, so the recomputed checksum is the one received. A
		// purge's is written as given.
		if d := diff(t, l, l2); d != "" {
			t.Fatalf("unstable LSP (-first +second):\n%s", d)
		}

		b2, err := l2.AppendBinary(nil)
		if err != nil {
			t.Fatalf("failed to re-append an LSP this package built: %v", err)
		}

		// cmp compares a []byte one element at a time, which stalls the
		// fuzzer while it minimizes a large input, so bytes.Equal decides
		// and diff only reports.
		if !bytes.Equal(b1, b2) {
			t.Fatalf("unstable encoding (-first +second):\n%s", diff(t, b1, b2))
		}
	})
}

// frrLSP returns a Level 2 LSP captured from FRR 10.7.0 on 2026-11-28 by
// the interop suite: FRR's own LSP, flooded once its point to point
// adjacency with this package's Circuit came up. FRR ran the suite's
// template, NET 49.0001.0000.0000.0002.00 with hostname frr-interop, on
// a link addressed from 192.0.2.0/24 and 2001:db8::/64.
//
// The capture is unedited: every octet is already neutral, so its
// checksum is FRR's own. It carries protocols supported, area addresses,
// the dynamic hostname "frr-interop", router capability and TE router ID
// 192.0.2.10, extended IS reachability to 0000.0000.0001.00, the IPv4
// interface address 192.0.2.10, and reachability to 192.0.2.0/24 and
// 2001:db8::/64. Each call returns a fresh copy for the caller to mutate.
func frrLSP(tb testing.TB) []byte {
	tb.Helper()

	s, err := os.ReadFile("testdata/frr-l2-lsp.hex")
	if err != nil {
		tb.Fatalf("failed to read capture: %v", err)
	}

	b, err := hex.DecodeString(strings.TrimSpace(string(s)))
	if err != nil {
		tb.Fatalf("failed to decode capture: %v", err)
	}

	return b
}

// lspFixture builds a Level 2 LSP from 0000.0000.0001 with some flags
// set and two TLVs, leaving Checksum zero for AppendBinary to compute.
func lspFixture(tb testing.TB) *isis.LSP {
	tb.Helper()

	area, err := isis.NewAreaAddress([]byte{0x49, 0x00, 0x01})
	if err != nil {
		tb.Fatalf("failed to build area address: %v", err)
	}

	areas, err := isis.AreaAddressesTLV([]isis.AreaAddress{area})
	if err != nil {
		tb.Fatalf("failed to build area addresses TLV: %v", err)
	}

	protocols, err := isis.ProtocolsSupportedTLV([]isis.NLPID{isis.NLPIDIPv4, isis.NLPIDIPv6})
	if err != nil {
		tb.Fatalf("failed to build protocols supported TLV: %v", err)
	}

	return &isis.LSP{
		Level:             isis.Level2,
		RemainingLifetime: 1200 * time.Second,
		ID: isis.LSPID{
			SystemID: isis.SystemID{0, 0, 0, 0, 0, 1},
			Fragment: 1,
		},
		SequenceNumber: 7,
		Flags:          (isis.LSPAttachedDefault | isis.LSPOverload).WithISType(isis.ISTypeLevel2),
		TLVs:           []isis.TLV{areas, protocols},
	}
}
