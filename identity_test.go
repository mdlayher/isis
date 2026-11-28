package isis_test

import (
	"bytes"
	"testing"

	"github.com/mdlayher/isis"
)

func TestParseNET(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		s    string
		area string
		id   isis.SystemID
	}{
		{
			name: "a two octet area",
			s:    "49.0001.0000.0000.0001.00",
			area: "49.0001",
			id:   isis.SystemID{0, 0, 0, 0, 0, 1},
		},
		{
			name: "a one octet area",
			s:    "49.0000.0000.0002.00",
			area: "49",
			id:   isis.SystemID{0, 0, 0, 0, 0, 2},
		},
		{
			name: "periods are decoration",
			s:    "490001000000000001" + "00",
			area: "49.0001",
			id:   isis.SystemID{0, 0, 0, 0, 0, 1},
		},
		{
			name: "a full twenty octet NSAP",
			s:    "49.0001.0203.0405.0607.0809.0a0b.0000.0000.0003.00",
			area: "49.0001.0203.0405.0607.0809.0a0b",
			id:   isis.SystemID{0, 0, 0, 0, 0, 3},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			area, id, err := isis.ParseNET(tt.s)
			if err != nil {
				t.Fatalf("failed to parse NET: %v", err)
			}

			if got := area.String(); got != tt.area {
				t.Fatalf("unexpected area address: want %q, got %q", tt.area, got)
			}

			if d := diff(t, tt.id, id); d != "" {
				t.Fatalf("unexpected system ID (-want +got):\n%s", d)
			}
		})
	}
}

func TestParseNETRejects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, s, err string
	}{
		{
			name: "not hexadecimal",
			s:    "49.0001.0000.0000.000z.00",
			err:  `isis: network entity title "49.0001.0000.0000.000z.00" is not hexadecimal`,
		},
		{
			name: "an odd number of digits",
			s:    "49.0001.0000.0000.0001.0",
			err:  `isis: network entity title "49.0001.0000.0000.0001.0" has an odd number of hexadecimal digits`,
		},
		{
			name: "no area address",
			s:    "0000.0000.0001.00",
			err:  `isis: network entity title "0000.0000.0001.00" is 7 octets, outside 8 to 20`,
		},
		{
			name: "a nonzero NSEL",
			s:    "49.0001.0000.0000.0001.01",
			err:  `isis: network entity title "49.0001.0000.0000.0001.01" must end in a zero NSEL octet: 0x01`,
		},
		{
			name: "past a twenty octet NSAP",
			s:    "49.0001.0203.0405.0607.0809.0a0b.0c.0000.0000.0003.00",
			err:  `isis: network entity title "49.0001.0203.0405.0607.0809.0a0b.0c.0000.0000.0003.00" is 21 octets, outside 8 to 20`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			area, id, err := isis.ParseNET(tt.s)
			if err == nil {
				t.Fatalf("expected an error, but parsed %s and %s", area, id)
			}

			if got := err.Error(); got != tt.err {
				t.Fatalf("unexpected error: want %q, got %q", tt.err, got)
			}
		})
	}
}

func TestIdentityStrings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		got  string
		want string
	}{
		{
			name: "system ID",
			got:  isis.SystemID{0, 0, 0, 0, 0, 1}.String(),
			want: "0000.0000.0001",
		},
		{
			name: "LSP ID",
			got:  isis.LSPID{SystemID: isis.SystemID{0, 0, 0, 0, 0, 1}}.String(),
			want: "0000.0000.0001.00-00",
		},
		{
			name: "pseudonode LSP ID fragment",
			got: isis.LSPID{
				SystemID:   isis.SystemID{0, 0, 0, 0, 0, 1},
				Pseudonode: 2,
				Fragment:   3,
			}.String(),
			want: "0000.0000.0001.02-03",
		},
		{
			name: "SNPA",
			got:  isis.AllISs().String(),
			want: "09:00:2b:00:00:05",
		},
		{
			name: "level",
			got:  isis.Level2.String(),
			want: "Level 2",
		},
		{
			name: "level set",
			got:  isis.Level1And2.String(),
			want: "Level 1 and 2",
		},
		{
			name: "topology",
			got:  isis.TopologyIPv6Unicast.String(),
			want: "IPv6 unicast",
		},
		{
			name: "unnamed topology",
			got:  isis.Topology(3).String(),
			want: "MT 3",
		},
		{
			name: "circuit type",
			got:  isis.CircuitPointToPoint.String(),
			want: "point to point",
		},
		{
			name: "unset circuit type",
			got:  isis.CircuitType(0).String(),
			want: "unknown(0)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if tt.got != tt.want {
				t.Fatalf("unexpected string: want %q, got %q", tt.want, tt.got)
			}
		})
	}
}

func TestLSPIDRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		id   isis.LSPID
		wire []byte
	}{
		{
			name: "pseudonode fragment",
			id: isis.LSPID{
				SystemID:   isis.SystemID{0, 0, 0, 0, 0, 1},
				Pseudonode: 2,
				Fragment:   3,
			},
			wire: []byte{0, 0, 0, 0, 0, 1, 2, 3},
		},
		{
			// A sequence numbers PDU's range may start here, so the zero
			// LSP ID has a wire form like any other.
			name: "zero",
			wire: make([]byte, 8),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b, err := tt.id.AppendBinary(nil)
			if err != nil {
				t.Fatalf("failed to append LSP ID: %v", err)
			}

			if d := diff(t, tt.wire, b); d != "" {
				t.Fatalf("unexpected LSP ID bytes (-want +got):\n%s", d)
			}

			id, err := isis.ParseLSPID(b)
			if err != nil {
				t.Fatalf("failed to parse LSP ID: %v", err)
			}

			if d := diff(t, tt.id, id); d != "" {
				t.Fatalf("unexpected LSP ID (-want +got):\n%s", d)
			}
		})
	}
}

func TestParseLSPIDRejects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		b    []byte
		err  string
	}{
		{
			name: "short",
			b:    make([]byte, 7),
			err:  "isis: LSP ID is 7 octets, not 8",
		},
		{
			name: "long",
			b:    make([]byte, 9),
			err:  "isis: LSP ID is 9 octets, not 8",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			id, err := isis.ParseLSPID(tt.b)
			if err == nil {
				t.Fatalf("expected an error, but parsed: %q", id)
			}

			if got := err.Error(); got != tt.err {
				t.Fatalf("unexpected error: want %q, got %q", tt.err, got)
			}
		})
	}
}

func TestLSPIDCompare(t *testing.T) {
	t.Parallel()

	// Each case is a pair with a before b, or equal when want is zero.
	// The order is the wire forms' octet by octet, so a field compares
	// only when every field before it is equal.
	tests := []struct {
		name string
		a, b isis.LSPID
		want int
	}{
		{
			name: "both zero",
			want: 0,
		},
		{
			name: "equal",
			a: isis.LSPID{
				SystemID:   isis.SystemID{0, 0, 0, 0, 0, 1},
				Pseudonode: 2,
				Fragment:   3,
			},
			b: isis.LSPID{
				SystemID:   isis.SystemID{0, 0, 0, 0, 0, 1},
				Pseudonode: 2,
				Fragment:   3,
			},
			want: 0,
		},
		{
			name: "system ID differs in its first octet",
			a: isis.LSPID{
				SystemID: isis.SystemID{0, 0, 0, 0, 0, 2},
			},
			b: isis.LSPID{
				SystemID: isis.SystemID{1, 0, 0, 0, 0, 1},
			},
			want: -1,
		},
		{
			name: "system ID differs in its last octet",
			a: isis.LSPID{
				SystemID: isis.SystemID{0, 0, 0, 0, 0, 1},
			},
			b: isis.LSPID{
				SystemID: isis.SystemID{0, 0, 0, 0, 0, 2},
			},
			want: -1,
		},
		{
			name: "system ID before pseudonode and fragment",
			a: isis.LSPID{
				SystemID:   isis.SystemID{0, 0, 0, 0, 0, 1},
				Pseudonode: 0xff,
				Fragment:   0xff,
			},
			b: isis.LSPID{
				SystemID: isis.SystemID{0, 0, 0, 0, 0, 2},
			},
			want: -1,
		},
		{
			name: "pseudonode differs",
			a: isis.LSPID{
				SystemID:   isis.SystemID{0, 0, 0, 0, 0, 1},
				Pseudonode: 1,
			},
			b: isis.LSPID{
				SystemID:   isis.SystemID{0, 0, 0, 0, 0, 1},
				Pseudonode: 2,
			},
			want: -1,
		},
		{
			name: "pseudonode before fragment",
			a: isis.LSPID{
				SystemID:   isis.SystemID{0, 0, 0, 0, 0, 1},
				Pseudonode: 1,
				Fragment:   0xff,
			},
			b: isis.LSPID{
				SystemID:   isis.SystemID{0, 0, 0, 0, 0, 1},
				Pseudonode: 2,
			},
			want: -1,
		},
		{
			name: "fragment differs",
			a: isis.LSPID{
				SystemID: isis.SystemID{0, 0, 0, 0, 0, 1},
				Fragment: 1,
			},
			b: isis.LSPID{
				SystemID: isis.SystemID{0, 0, 0, 0, 0, 1},
				Fragment: 2,
			},
			want: -1,
		},
		{
			// The bounds of a CSNP describing a whole database.
			name: "zero before all ones",
			b: isis.LSPID{
				SystemID:   isis.SystemID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
				Pseudonode: 0xff,
				Fragment:   0xff,
			},
			want: -1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tt.a.Compare(tt.b); got != tt.want {
				t.Fatalf("unexpected %s compared to %s: want %d, got %d", tt.a, tt.b, tt.want, got)
			}

			if got := tt.b.Compare(tt.a); got != -tt.want {
				t.Fatalf("unexpected %s compared to %s: want %d, got %d", tt.b, tt.a, -tt.want, got)
			}

			// The order is the wire forms' order, as documented.
			wa, err := tt.a.AppendBinary(nil)
			if err != nil {
				t.Fatalf("failed to append LSP ID: %v", err)
			}

			wb, err := tt.b.AppendBinary(nil)
			if err != nil {
				t.Fatalf("failed to append LSP ID: %v", err)
			}

			if got := bytes.Compare(wa, wb); got != tt.want {
				t.Fatalf("unexpected wire order of %x and %x: want %d, got %d", wa, wb, tt.want, got)
			}
		})
	}
}

func TestLevelSetHas(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		s      isis.LevelSet
		l1, l2 bool
	}{
		{
			name: "Level 1 only",
			s:    isis.Level1Only,
			l1:   true,
		},
		{
			name: "Level 2 only",
			s:    isis.Level2Only,
			l2:   true,
		},
		{
			name: "both levels",
			s:    isis.Level1And2,
			l1:   true,
			l2:   true,
		},
		{
			name: "no levels",
			s:    0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tt.s.Has(isis.Level1); got != tt.l1 {
				t.Fatalf("unexpected Level 1 membership: want %t, got %t", tt.l1, got)
			}

			if got := tt.s.Has(isis.Level2); got != tt.l2 {
				t.Fatalf("unexpected Level 2 membership: want %t, got %t", tt.l2, got)
			}
		})
	}
}

func TestNewAreaAddressRejects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		n    int
		err  string
	}{
		{
			name: "empty",
			n:    0,
			err:  "isis: area address must be 1 to 20 octets: 0 octets",
		},
		{
			name: "past a twenty octet NSAP",
			n:    21,
			err:  "isis: area address must be 1 to 20 octets: 21 octets",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a, err := isis.NewAreaAddress(make([]byte, tt.n))
			if err == nil {
				t.Fatalf("expected an error, but built %s", a)
			}

			if got := err.Error(); got != tt.err {
				t.Fatalf("unexpected error: want %q, got %q", tt.err, got)
			}
		})
	}
}
