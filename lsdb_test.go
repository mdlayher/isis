package isis

import (
	"iter"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// t0 is when a test's LSDB first stores an LSP. Every later offer happens
// at a fixed distance from it, so time is a value each test passes in. It
// is never modified.
var t0 = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

func Test_lsdbOffer(t *testing.T) {
	t.Parallel()

	// What the LSDB holds for the LSP after the offer.
	const (
		holdsNone = iota
		holdsReceived
		holdsHeld
		holdsPurge
	)

	tests := []struct {
		name     string
		held     []*LSP
		received *LSP
		want     lspVerdict
		holds    int
	}{
		{
			name:     "a live LSP not held",
			received: liveLSP(5, "a"),
			want:     lspNewer,
			holds:    holdsReceived,
		},
		{
			name:     "a purge not held",
			received: purgeLSP(5, 0x1111),
			want:     lspNotHeld,
			holds:    holdsNone,
		},
		{
			name:     "a higher sequence number",
			held:     []*LSP{liveLSP(5, "a")},
			received: liveLSP(6, "b"),
			want:     lspNewer,
			holds:    holdsReceived,
		},
		{
			name:     "a purge with a higher sequence number",
			held:     []*LSP{liveLSP(5, "a")},
			received: purgeLSP(6, 0x1111),
			want:     lspNewer,
			holds:    holdsReceived,
		},
		{
			name:     "a lower sequence number",
			held:     []*LSP{liveLSP(6, "a")},
			received: liveLSP(5, "a"),
			want:     lspOlder,
			holds:    holdsHeld,
		},
		{
			name:     "a purge with a lower sequence number",
			held:     []*LSP{liveLSP(6, "a")},
			received: purgeLSP(5, 0x1111),
			want:     lspOlder,
			holds:    holdsHeld,
		},
		{
			name:     "both live with equal checksums",
			held:     []*LSP{liveLSP(5, "a")},
			received: liveLSP(5, "a"),
			want:     lspSame,
			holds:    holdsHeld,
		},
		{
			name: "both purges with different checksums",
			held: []*LSP{
				liveLSP(5, "a"),
				purgeLSP(5, 0x1111),
			},
			received: purgeLSP(5, 0x2222),
			want:     lspSame,
			holds:    holdsHeld,
		},
		{
			name:     "a purge of the live LSP held",
			held:     []*LSP{liveLSP(5, "a")},
			received: purgeLSP(5, 0x2222),
			want:     lspNewer,
			holds:    holdsReceived,
		},
		{
			name: "a live LSP where a purge is held",
			held: []*LSP{
				liveLSP(5, "a"),
				purgeLSP(5, 0x1111),
			},
			received: liveLSP(5, "a"),
			want:     lspOlder,
			holds:    holdsHeld,
		},
		{
			name:     "both live with different checksums",
			held:     []*LSP{liveLSP(5, "a")},
			received: liveLSP(5, "b"),
			want:     lspConflict,
			holds:    holdsPurge,
		},
		{
			name: "a lifetime above the maximum age",
			received: &LSP{
				Level:             Level2,
				RemainingLifetime: 3600 * time.Second,
				ID:                testLSPID,
				SequenceNumber:    5,
				Flags:             LSPFlags(0).WithISType(ISTypeLevel2),
			},
			want:  lspNewer,
			holds: holdsReceived,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := testLSDB(t)

			var held []byte
			for _, l := range tt.held {
				_, held = encodeLSP(t, l)
				if _, _, err := db.offer(t0, l, held); err != nil {
					t.Fatalf("failed to offer held LSP: %v", err)
				}
			}

			now := t0.Add(10 * time.Second)
			received, b := encodeLSP(t, tt.received)

			v, got, err := db.offer(now, received, b)
			if err != nil {
				t.Fatalf("failed to offer: %v", err)
			}

			if v != tt.want {
				t.Fatalf("want verdict %q, got %q", tt.want, v)
			}

			var want []*storedLSP
			switch tt.holds {
			case holdsReceived:
				want = append(want, wantStored(t, now, b))
			case holdsHeld:
				want = append(want, wantStored(t, t0, held))
			case holdsPurge:
				want = append(want, wantPurge(t, now, held))
			}

			if diff := cmp.Diff(want, slices.Collect(db.all()), storedLSPOpts); diff != "" {
				t.Fatalf("unexpected LSDB contents (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(db.lookup(testLSPID), got, storedLSPOpts); diff != "" {
				t.Fatalf("offer did not return the copy held (-want +got):\n%s", diff)
			}
		})
	}
}

func Test_lsdbOfferConflictPurge(t *testing.T) {
	t.Parallel()

	db := testLSDB(t)

	l, b := encodeLSP(t, liveLSP(5, "a"))
	_, before, err := db.offer(t0, l, b)
	if err != nil {
		t.Fatalf("failed to offer held LSP: %v", err)
	}

	original := slices.Clone(before.raw)
	now := t0.Add(10 * time.Second)
	conflicting, cb := encodeLSP(t, liveLSP(5, "b"))

	v, after, err := db.offer(now, conflicting, cb)
	if err != nil {
		t.Fatalf("failed to offer conflicting LSP: %v", err)
	}

	if v != lspConflict {
		t.Fatalf("want verdict %q, got %q", lspConflict, v)
	}

	purge, err := ParseLSP(after.raw)
	if err != nil {
		t.Fatalf("failed to parse purge: %v", err)
	}

	want := &LSP{
		Level:          Level2,
		ID:             testLSPID,
		SequenceNumber: 5,
		Checksum:       l.Checksum,
		Flags:          l.Flags,
	}

	if diff := cmp.Diff(want, purge); diff != "" {
		t.Fatalf("unexpected purge (-want +got):\n%s", diff)
	}

	if diff := cmp.Diff(want, after.lsp); diff != "" {
		t.Fatalf("unexpected stored purge (-want +got):\n%s", diff)
	}

	if got, want := len(after.raw), PDUL2LinkState.fixedHeaderLen(); got != want {
		t.Fatalf("want purge of %d octets, got %d", want, got)
	}

	// The copy held before the conflict may still be queued to send, so
	// stripping it leaves it untouched.
	if diff := cmp.Diff(original, before.raw); diff != "" {
		t.Fatalf("conflict modified the copy held before it (-want +got):\n%s", diff)
	}
}

func Test_lsdbOfferCopies(t *testing.T) {
	t.Parallel()

	db := testLSDB(t)

	b := hexFixture(t, "testdata/frr-l2-lsp.hex")
	l, err := ParseLSP(b)
	if err != nil {
		t.Fatalf("failed to parse FRR LSP: %v", err)
	}

	// A Transport reuses its read buffer, so the received octets change
	// under the LSDB as soon as the next PDU arrives.
	want := wantStored(t, t0, slices.Clone(b))
	if _, _, err := db.offer(t0, l, b); err != nil {
		t.Fatalf("failed to offer: %v", err)
	}

	for i := range b {
		b[i] = 0xff
	}

	if diff := cmp.Diff(want, db.lookup(l.ID), storedLSPOpts); diff != "" {
		t.Fatalf("caller's octets reached the LSDB (-want +got):\n%s", diff)
	}
}

func Test_lsdbOfferTrimsPadding(t *testing.T) {
	t.Parallel()

	db := testLSDB(t)

	// An Ethernet frame is padded to its minimum length, so the octets a
	// Transport reads may run past the PDU length field.
	l, b := encodeLSP(t, liveLSP(5, "a"))
	padded := append(slices.Clone(b), make([]byte, 32)...)

	_, got, err := db.offer(t0, l, padded)
	if err != nil {
		t.Fatalf("failed to offer: %v", err)
	}

	if diff := cmp.Diff(b, got.raw); diff != "" {
		t.Fatalf("unexpected stored octets (-want +got):\n%s", diff)
	}
}

func Test_lsdbOfferRejects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		lsp  *LSP
		err  string
	}{
		{
			name: "the other level",
			lsp: &LSP{
				Level:             Level1,
				RemainingLifetime: 1200 * time.Second,
				ID:                testLSPID,
				SequenceNumber:    5,
				Flags:             LSPFlags(0).WithISType(ISTypeLevel1),
			},
			err: "isis: Level 1 LSP 0000.0000.0002.00-00 offered to the Level 2 LSDB",
		},
		{
			name: "sequence number zero",
			lsp:  liveLSP(0, "a"),
			err:  "isis: LSP 0000.0000.0002.00-00 carries sequence number 0, which no originator sends",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := testLSDB(t)
			l, b := encodeLSP(t, tt.lsp)

			_, _, err := db.offer(t0, l, b)
			if err == nil {
				t.Fatal("expected an error, but none occurred")
			}

			if got := err.Error(); got != tt.err {
				t.Fatalf("want error %q, got %q", tt.err, got)
			}

			if got := slices.Collect(db.all()); len(got) != 0 {
				t.Fatalf("want an empty LSDB, got %d LSPs", len(got))
			}
		})
	}
}

func Test_newLSDB(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		level Level
		err   string
	}{
		{
			name:  "Level 1",
			level: Level1,
		},
		{
			name:  "Level 2",
			level: Level2,
		},
		{
			name: "no level",
			err:  "isis: LSDB level 0 is neither Level 1 nor Level 2",
		},
		{
			name:  "both levels",
			level: Level(Level1And2),
			err:   "isis: LSDB level 3 is neither Level 1 nor Level 2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := newLSDB(tt.level)
			if tt.err == "" {
				if err != nil {
					t.Fatalf("failed to create LSDB: %v", err)
				}

				return
			}

			if err == nil {
				t.Fatal("expected an error, but none occurred")
			}

			if got := err.Error(); got != tt.err {
				t.Fatalf("want error %q, got %q", tt.err, got)
			}
		})
	}
}

func Test_lsdbCompare(t *testing.T) {
	t.Parallel()

	// The LSDB holds a live LSP at testLSPID and a purge at purgedID.
	purgedID := LSPID{
		SystemID: testLSPID.SystemID,
		Fragment: 1,
	}

	db := testLSDB(t)

	live, b := encodeLSP(t, liveLSP(5, "a"))
	if _, _, err := db.offer(t0, live, b); err != nil {
		t.Fatalf("failed to offer live LSP: %v", err)
	}

	for _, version := range []*LSP{liveLSP(5, "a"), purgeLSP(5, 0x1111)} {
		version.ID = purgedID
		l, b := encodeLSP(t, version)
		if _, _, err := db.offer(t0, l, b); err != nil {
			t.Fatalf("failed to offer purged LSP: %v", err)
		}
	}

	// Comparing stores nothing, so the LSDB holds this afterward.
	before := slices.Collect(db.all())

	tests := []struct {
		name  string
		entry LSPEntry
		want  lspVerdict
	}{
		{
			name: "a higher sequence number",
			entry: LSPEntry{
				RemainingLifetime: 1200 * time.Second,
				ID:                testLSPID,
				SequenceNumber:    6,
				Checksum:          0x1234,
			},
			want: lspNewer,
		},
		{
			name: "a lower sequence number",
			entry: LSPEntry{
				RemainingLifetime: 1200 * time.Second,
				ID:                testLSPID,
				SequenceNumber:    4,
				Checksum:          live.Checksum,
			},
			want: lspOlder,
		},
		{
			name: "a request with sequence number zero",
			entry: LSPEntry{
				ID: testLSPID,
			},
			want: lspOlder,
		},
		{
			name: "equal checksums",
			entry: LSPEntry{
				RemainingLifetime: 1000 * time.Second,
				ID:                testLSPID,
				SequenceNumber:    5,
				Checksum:          live.Checksum,
			},
			want: lspSame,
		},
		{
			name: "different checksums",
			entry: LSPEntry{
				RemainingLifetime: 1200 * time.Second,
				ID:                testLSPID,
				SequenceNumber:    5,
				Checksum:          live.Checksum + 1,
			},
			want: lspConflict,
		},
		{
			name: "a purge of the live LSP held",
			entry: LSPEntry{
				ID:             testLSPID,
				SequenceNumber: 5,
				Checksum:       live.Checksum,
			},
			want: lspNewer,
		},
		{
			name: "a live entry where a purge is held",
			entry: LSPEntry{
				RemainingLifetime: 1200 * time.Second,
				ID:                purgedID,
				SequenceNumber:    5,
				Checksum:          0x1111,
			},
			want: lspOlder,
		},
		{
			name: "a purge where a purge is held",
			entry: LSPEntry{
				ID:             purgedID,
				SequenceNumber: 5,
				Checksum:       0x2222,
			},
			want: lspSame,
		},
		{
			name: "an LSP not held",
			entry: LSPEntry{
				RemainingLifetime: 1200 * time.Second,
				ID: LSPID{
					SystemID: SystemID{0, 0, 0, 0, 0, 3},
				},
				SequenceNumber: 5,
				Checksum:       0x1234,
			},
			want: lspNotHeld,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			v, got := db.compare(t0.Add(10*time.Second), tt.entry)
			if v != tt.want {
				t.Fatalf("want verdict %q, got %q", tt.want, v)
			}

			if diff := cmp.Diff(db.lookup(tt.entry.ID), got, storedLSPOpts); diff != "" {
				t.Fatalf("compare did not return the copy held (-want +got):\n%s", diff)
			}
		})
	}

	t.Cleanup(func() {
		if diff := cmp.Diff(before, slices.Collect(db.all()), storedLSPOpts); diff != "" {
			t.Errorf("compare changed the LSDB (-want +got):\n%s", diff)
		}
	})
}

func Test_lsdbOrder(t *testing.T) {
	t.Parallel()

	// IDs differing in each field, so the order exercises every one of
	// them, offered out of order.
	ids := []LSPID{
		{
			SystemID: SystemID{0, 0, 0, 0, 0, 2},
			Fragment: 1,
		},
		{
			SystemID: SystemID{0, 0, 0, 0, 0, 1},
		},
		{
			SystemID:   SystemID{0, 0, 0, 0, 0, 2},
			Pseudonode: 1,
		},
		{
			SystemID: SystemID{0, 0, 0, 0, 0, 2},
		},
		{
			SystemID: SystemID{0, 0, 0, 0, 1, 0},
		},
	}

	sorted := slices.SortedFunc(slices.Values(ids), LSPID.Compare)

	db := testLSDB(t)
	for _, id := range ids {
		version := liveLSP(5, "a")
		version.ID = id
		l, b := encodeLSP(t, version)
		if _, _, err := db.offer(t0, l, b); err != nil {
			t.Fatalf("failed to offer %s: %v", id, err)
		}
	}

	if diff := cmp.Diff(sorted, collectIDs(db.all())); diff != "" {
		t.Fatalf("unexpected order (-want +got):\n%s", diff)
	}

	var ones LSPID
	for i := range ones.SystemID {
		ones.SystemID[i] = 0xff
	}

	ones.Pseudonode, ones.Fragment = 0xff, 0xff

	tests := []struct {
		name       string
		start, end LSPID
		want       []LSPID
	}{
		{
			name: "zero to all ones",
			end:  ones,
			want: sorted,
		},
		{
			name:  "bounds on entries",
			start: sorted[1],
			end:   sorted[3],
			want:  sorted[1:4],
		},
		{
			name: "bounds between entries",
			start: LSPID{
				SystemID: SystemID{0, 0, 0, 0, 0, 1},
				Fragment: 1,
			},
			end: LSPID{
				SystemID:   SystemID{0, 0, 0, 0, 0, 2},
				Pseudonode: 1,
				Fragment:   1,
			},
			want: sorted[1:4],
		},
		{
			name:  "one entry",
			start: sorted[2],
			end:   sorted[2],
			want:  sorted[2:3],
		},
		{
			name: "between two entries",
			start: LSPID{
				SystemID: SystemID{0, 0, 0, 0, 0, 1},
				Fragment: 1,
			},
			end: LSPID{
				SystemID: SystemID{0, 0, 0, 0, 0, 1},
				Fragment: 0xff,
			},
		},
		{
			name: "after the last entry",
			start: LSPID{
				SystemID: SystemID{0, 0, 0, 0, 1, 1},
			},
			end: ones,
		},
		{
			name:  "start after end",
			start: sorted[3],
			end:   sorted[1],
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if diff := cmp.Diff(tt.want, collectIDs(db.between(tt.start, tt.end))); diff != "" {
				t.Fatalf("unexpected LSPs (-want +got):\n%s", diff)
			}
		})
	}
}

func Benchmark_lsdb(b *testing.B) {
	// A large Level 2 domain: 10,000 LSPs, from 2,500 systems of four
	// fragments each.
	const n = 10_000

	type received struct {
		lsp *LSP
		b   []byte
	}

	lsps := make([]received, 0, n)
	for i := range n {
		version := liveLSP(5, "a")
		version.ID = LSPID{
			SystemID: SystemID{0, 0, 0, 0, byte(i / 4 >> 8), byte(i / 4)},
			Fragment: byte(i % 4),
		}

		// System ID zero is not an LSP, so the systems start from one.
		version.ID.SystemID[3] = 1

		l, raw := encodeLSP(b, version)
		lsps = append(lsps, received{
			lsp: l,
			b:   raw,
		})
	}

	// LSPs arrive in no particular order, so the fill offers them in a
	// fixed shuffle.
	rand.New(rand.NewPCG(1, 2)).Shuffle(n, func(i, j int) {
		lsps[i], lsps[j] = lsps[j], lsps[i]
	})

	fill := func(b *testing.B) *lsdb {
		b.Helper()

		db := testLSDB(b)
		for _, r := range lsps {
			if _, _, err := db.offer(t0, r.lsp, r.b); err != nil {
				b.Fatalf("failed to offer: %v", err)
			}
		}

		return db
	}

	b.Run("fill", func(b *testing.B) {
		for b.Loop() {
			fill(b)
		}
	})

	db := fill(b)

	b.Run("offer same", func(b *testing.B) {
		var i int
		for b.Loop() {
			r := lsps[i%n]
			if _, _, err := db.offer(t0, r.lsp, r.b); err != nil {
				b.Fatalf("failed to offer: %v", err)
			}

			i++
		}
	})

	b.Run("compare", func(b *testing.B) {
		var i int
		for b.Loop() {
			l := lsps[i%n].lsp
			db.compare(t0, LSPEntry{
				RemainingLifetime: l.RemainingLifetime,
				ID:                l.ID,
				SequenceNumber:    l.SequenceNumber,
				Checksum:          l.Checksum,
			})

			i++
		}
	})

	b.Run("all", func(b *testing.B) {
		for b.Loop() {
			for range db.all() {
			}
		}
	})
}

// testLSPID is the LSP most LSDB tests offer versions of. It is never
// modified.
var testLSPID = LSPID{
	SystemID: SystemID{0, 0, 0, 0, 0, 2},
}

// storedLSPOpts lets cmp compare a storedLSP's unexported fields. It is
// never modified.
var storedLSPOpts = cmp.AllowUnexported(storedLSP{})

// testLSDB returns an empty Level 2 LSDB.
func testLSDB(tb testing.TB) *lsdb {
	tb.Helper()

	db, err := newLSDB(Level2)
	if err != nil {
		tb.Fatalf("failed to create LSDB: %v", err)
	}

	return db
}

// liveLSP returns a live Level 2 LSP at testLSPID with sequence number
// seq, whose hostname TLV host gives each content its own checksum.
func liveLSP(seq uint32, host string) *LSP {
	return &LSP{
		Level:             Level2,
		RemainingLifetime: 1200 * time.Second,
		ID:                testLSPID,
		SequenceNumber:    seq,
		Flags:             LSPFlags(0).WithISType(ISTypeLevel2),
		TLVs: []TLV{{
			Type:  TLVDynamicHostname,
			Value: []byte(host),
		}},
	}
}

// purgeLSP returns a header-only Level 2 purge at testLSPID with
// sequence number seq, carrying checksum sum as written.
func purgeLSP(seq uint32, sum uint16) *LSP {
	return &LSP{
		Level:          Level2,
		ID:             testLSPID,
		SequenceNumber: seq,
		Checksum:       sum,
		Flags:          LSPFlags(0).WithISType(ISTypeLevel2),
	}
}

// encodeLSP encodes l and parses it back, as a Circuit would hand the
// LSDB an LSP it received, so the parsed LSP carries its checksum.
func encodeLSP(tb testing.TB, l *LSP) (*LSP, []byte) {
	tb.Helper()

	b, err := l.AppendBinary(nil)
	if err != nil {
		tb.Fatalf("failed to encode LSP: %v", err)
	}

	p, err := ParseLSP(b)
	if err != nil {
		tb.Fatalf("failed to parse LSP: %v", err)
	}

	return p, b
}

// wantStored returns the storedLSP an LSDB holds after storing b, an
// LSP exactly one PDU long, at time at.
func wantStored(t *testing.T, at time.Time, b []byte) *storedLSP {
	t.Helper()

	l, err := ParseLSP(b)
	if err != nil {
		t.Fatalf("failed to parse LSP: %v", err)
	}

	return &storedLSP{
		raw:     b,
		lsp:     l,
		expires: at.Add(l.RemainingLifetime),
	}
}

// wantPurge returns the header-only purge an LSDB holds at time at after
// stripping b, encoded by the codec rather than by the LSDB.
func wantPurge(t *testing.T, at time.Time, b []byte) *storedLSP {
	t.Helper()

	l, err := ParseLSP(b)
	if err != nil {
		t.Fatalf("failed to parse LSP: %v", err)
	}

	l.RemainingLifetime = 0
	l.TLVs = nil

	_, raw := encodeLSP(t, l)
	return wantStored(t, at, raw)
}

// collectIDs returns the LSPIDs of seq in order.
func collectIDs(seq iter.Seq[*storedLSP]) []LSPID {
	var ids []LSPID
	for s := range seq {
		ids = append(ids, s.lsp.ID)
	}

	return ids
}
