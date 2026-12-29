package isis_test

import (
	"context"
	"encoding"
	"errors"
	"log/slog"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mdlayher/isis"
)

// psnpInterval is ISO 10589's partialSNPInterval, which a Circuit
// jitters down by up to a quarter.
const psnpInterval = 2 * time.Second

// An LSP from an Up neighbor is stored and acknowledged in a PSNP no
// sooner than the jittered interval allows and no later than the
// interval, and the database shows it with its lifetime counting down
// from the moment it was stored.
func TestInstanceStoresAndAcknowledgesLSP(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := upInstanceRig(t, instanceRigConfig{}, endB)
		defer r.stopFar(t)
		defer r.stop(t)

		lsp := mustEncode(t, testLSP(endB.sys, 5))
		start := time.Now()
		inject(t, r.far[0].tr, lsp)

		got := r.local[0].sentPSNP(t)
		if d := time.Since(start); d < psnpInterval*3/4 || d > psnpInterval {
			t.Fatalf("PSNP sent %s after the LSP, outside [%s, %s]", d, psnpInterval*3/4, psnpInterval)
		}

		// The entry is recorded as the LSP is stored, which already counts
		// one second spent.
		want := []isis.LSPEntry{entryOf(t, lsp, 1199*time.Second)}
		if d := diff(t, want, got); d != "" {
			t.Fatalf("unexpected PSNP entries (-want +got):\n%s", d)
		}

		time.Sleep(time.Until(start.Add(3 * time.Second)))
		wantLSDB(t, r.i, isis.Level2, []*isis.LSP{parsedLSP(t, lsp, 1196*time.Second)})
	})
}

// The same LSP sent again is acknowledged again, and the database keeps
// the copy it already holds: the acknowledgement and the database both
// count the lifetime from the first copy.
func TestInstanceAcknowledgesResentLSP(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := upInstanceRig(t, instanceRigConfig{}, endB)
		defer r.stopFar(t)
		defer r.stop(t)

		lsp := mustEncode(t, testLSP(endB.sys, 5))
		start := time.Now()
		inject(t, r.far[0].tr, lsp)
		r.local[0].sentPSNP(t)

		time.Sleep(time.Until(start.Add(10 * time.Second)))
		before := lsdb(t, r.i, isis.Level2)

		inject(t, r.far[0].tr, lsp)
		synctest.Wait()

		if d := diff(t, before, lsdb(t, r.i, isis.Level2)); d != "" {
			t.Fatalf("the resent LSP changed the database (-want +got):\n%s", d)
		}

		want := []isis.LSPEntry{entryOf(t, lsp, 1189*time.Second)}
		if d := diff(t, want, r.local[0].sentPSNP(t)); d != "" {
			t.Fatalf("unexpected PSNP entries (-want +got):\n%s", d)
		}
	})
}

// A CSNP naming an LSP the Instance lacks draws a request: an entry with
// sequence number zero and the lifetime and checksum the CSNP named. The
// LSP then arriving is stored and acknowledged.
func TestInstanceRequestsLSPFromCSNP(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := upInstanceRig(t, instanceRigConfig{}, endB)
		defer r.stopFar(t)
		defer r.stop(t)

		lsp := mustEncode(t, testLSP(endB.sys, 5))
		named := entryOf(t, lsp, 1000*time.Second)
		inject(t, r.far[0].tr, mustCSNP(t, endB.sys, []isis.LSPEntry{named}))

		request := named
		request.SequenceNumber = 0
		if d := diff(t, []isis.LSPEntry{request}, r.local[0].sentPSNP(t)); d != "" {
			t.Fatalf("unexpected request (-want +got):\n%s", d)
		}

		inject(t, r.far[0].tr, lsp)

		want := []isis.LSPEntry{entryOf(t, lsp, 1199*time.Second)}
		if d := diff(t, want, r.local[0].sentPSNP(t)); d != "" {
			t.Fatalf("unexpected acknowledgement (-want +got):\n%s", d)
		}

		if got := lsdb(t, r.i, isis.Level2); len(got) != 1 || got[0].ID != named.ID {
			t.Fatalf("expected the database to hold %s alone, but it holds %+v", named.ID, got)
		}
	})
}

// An entry newer than the copy held draws a request, whether a CSNP or a
// PSNP carries it. An entry the same as the copy held draws nothing, and
// neither does an entry for an LSP the Instance lacks whose remaining
// lifetime, checksum, or sequence number is zero, or which names the
// Instance's own LSP.
func TestInstanceRequestsNewerEntries(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := upInstanceRig(t, instanceRigConfig{}, endB)
		defer r.stopFar(t)
		defer r.stop(t)

		x := mustEncode(t, testLSP(sysID(4), 5))
		y := mustEncode(t, testLSP(sysID(5), 5))
		z := mustEncode(t, testLSP(sysID(6), 5))
		inject(t, r.far[0].tr, x, y, z)
		r.local[0].sentPSNP(t)

		newerX := entryOf(t, x, 1000*time.Second)
		newerX.SequenceNumber = 6

		newerY := entryOf(t, y, 1000*time.Second)
		newerY.SequenceNumber = 6

		// Each of these names an LSP the Instance lacks.
		unknown := isis.LSPEntry{
			RemainingLifetime: 1000 * time.Second,
			ID:                isis.LSPID{SystemID: sysID(7)},
			SequenceNumber:    3,
			Checksum:          0x1234,
		}

		zeroLifetime, zeroChecksum, zeroSequence, own := unknown, unknown, unknown, unknown
		zeroLifetime.RemainingLifetime = 0
		zeroChecksum.Checksum = 0
		zeroSequence.SequenceNumber = 0
		own.ID.SystemID = endA.sys

		inject(t, r.far[0].tr,
			mustCSNP(t, endB.sys, []isis.LSPEntry{
				newerX,
				entryOf(t, z, 1000*time.Second),
				zeroLifetime,
				zeroChecksum,
				zeroSequence,
				own,
			}),
			mustPSNP(t, endB.sys, []isis.LSPEntry{newerY}),
		)

		requestX, requestY := newerX, newerY
		requestX.SequenceNumber, requestY.SequenceNumber = 0, 0

		if d := diff(t, []isis.LSPEntry{requestX, requestY}, r.local[0].sentPSNP(t)); d != "" {
			t.Fatalf("unexpected requests (-want +got):\n%s", d)
		}
	})
}

// A purge of an LSP the Instance does not hold is acknowledged as it
// arrived, and not stored.
func TestInstanceAcknowledgesUnknownPurge(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := upInstanceRig(t, instanceRigConfig{}, endB)
		defer r.stopFar(t)
		defer r.stop(t)

		purge := testLSP(endB.sys, 7)
		purge.RemainingLifetime = 0
		purge.Checksum = 0x1234
		purge.TLVs = nil

		b := mustEncode(t, purge)
		inject(t, r.far[0].tr, b)

		if d := diff(t, []isis.LSPEntry{entryOf(t, b, 0)}, r.local[0].sentPSNP(t)); d != "" {
			t.Fatalf("unexpected acknowledgement (-want +got):\n%s", d)
		}

		wantLSDB(t, r.i, isis.Level2, nil)
	})
}

// A Circuit drops an LSP or sequence numbers PDU which its adjacency does
// not admit or which fails to parse. Each case sends what must be
// dropped, then a valid LSP, and requires the next PSNP to acknowledge
// the valid LSP alone and the database to hold it alone.
func TestInstanceDropsFloodedPDUs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  instanceRigConfig
		drop func(t *testing.T) [][]byte
	}{
		{
			// The rig's far end is scripted, so nothing is Up until the
			// case's PDUs have been dropped.
			name: "no adjacency yet",
			cfg:  instanceRigConfig{Scripted: true},
			drop: func(t *testing.T) [][]byte {
				return [][]byte{
					mustEncode(t, testLSP(sysID(4), 5)),
					mustCSNP(t, endB.sys, []isis.LSPEntry{unknownEntry()}),
					mustPSNP(t, endB.sys, []isis.LSPEntry{unknownEntry()}),
				}
			},
		},
		{
			// The far end runs Level 2 only, so the adjacency is Level 2
			// only, and Level 1 PDUs have no adjacency to admit them.
			name: "adjacency at the other level",
			cfg:  instanceRigConfig{Levels: isis.Level1And2},
			drop: func(t *testing.T) [][]byte {
				l1 := testLSP(sysID(4), 5)
				l1.Level = isis.Level1
				l1.Flags = isis.LSPFlags(0).WithISType(isis.ISTypeLevel1)

				csnp := &isis.CSNP{
					Level:    isis.Level1,
					SourceID: endB.sys,
					End:      allOnesLSPID,
					TLVs:     entriesTLVs(t, []isis.LSPEntry{unknownEntry()}),
				}

				return [][]byte{mustEncode(t, l1), mustEncode(t, csnp)}
			},
		},
		{
			name: "sequence numbers PDUs from another system",
			drop: func(t *testing.T) [][]byte {
				return [][]byte{
					mustCSNP(t, endC.sys, []isis.LSPEntry{unknownEntry()}),
					mustPSNP(t, endC.sys, []isis.LSPEntry{unknownEntry()}),
				}
			},
		},
		{
			name: "an LSP with this system's ID",
			drop: func(t *testing.T) [][]byte {
				return [][]byte{mustEncode(t, testLSP(endA.sys, 5))}
			},
		},
		{
			name: "a damaged checksum",
			drop: func(t *testing.T) [][]byte {
				b := mustEncode(t, testLSP(sysID(4), 5))
				b[len(b)-1] ^= 0xff
				return [][]byte{b}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				r := newInstanceRigWith(t, tt.cfg, endB)
				defer r.stopFar(t)
				defer r.stop(t)

				if !tt.cfg.Scripted {
					r.local[0].waitAdjacency(t, isis.AdjacencyUp)
					r.far[0].waitAdjacency(t, isis.AdjacencyUp)
				}

				inject(t, r.far[0].tr, tt.drop(t)...)
				synctest.Wait()

				// One hello in reply to the Circuit's opening hello brings the
				// adjacency Up, and lasts a holding time, which outlasts a
				// PSNP interval.
				if tt.cfg.Scripted {
					inject(t, r.far[0].tr, scriptedHello(t, isis.Level2Only, isis.ThreeWayAdjacency{
						State:                          isis.ThreeWayInitializing,
						ExtendedLocalCircuitID:         endB.id,
						NeighborSystemID:               endA.sys,
						NeighborExtendedLocalCircuitID: endA.id,
					}))

					r.local[0].waitAdjacency(t, isis.AdjacencyUp)
				}

				valid := mustEncode(t, testLSP(endB.sys, 5))
				inject(t, r.far[0].tr, valid)

				if d := diff(t, []isis.LSPEntry{entryOf(t, valid, 1199*time.Second)}, r.local[0].sentPSNP(t)); d != "" {
					t.Fatalf("unexpected PSNP entries (-want +got):\n%s", d)
				}

				if got := lsdb(t, r.i, isis.Level2); len(got) != 1 || got[0].ID.SystemID != endB.sys {
					t.Fatalf("expected the database to hold the valid LSP alone, but it holds %+v", got)
				}

				if tt.cfg.Levels.Has(isis.Level1) {
					wantLSDB(t, r.i, isis.Level1, nil)
				}
			})
		})
	}
}

// An adjacency going Down empties the PSNP set, so the entry recorded
// for an LSP while the adjacency was Up is never sent, even once the
// adjacency is Up again.
func TestInstanceAdjacencyDownEmptiesPSNPs(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := upInstanceRig(t, instanceRigConfig{}, endB)
		defer r.stopFar(t)
		defer r.stop(t)

		inject(t, r.far[0].tr, mustEncode(t, testLSP(endB.sys, 5)))
		synctest.Wait()

		r.local[0].c.SetUsable(endB.sys, false)
		r.local[0].wantAdjacency(t, isis.AdjacencyDown)
		r.local[0].waitAdjacency(t, isis.AdjacencyUp)

		time.Sleep(2 * psnpInterval)
		synctest.Wait()

		for _, te := range r.local[0].tapped() {
			if te.Event.Direction == isis.DirectionSent && te.Event.Header.Type == isis.PDUL2PartialSequence {
				t.Fatalf("expected no PSNP after the adjacency went Down, but sent %x", te.Event.Raw)
			}
		}
	})
}

// More entries than one PSNP holds go out as several PSNPs, back to back
// at one firing, each filled to the link's PDU size before the next
// starts.
func TestInstanceSendsManyPSNPsAtOnce(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := upInstanceRig(t, instanceRigConfig{}, endB)
		defer r.stopFar(t)
		defer r.stop(t)

		// A CSNP holds 90 entries on the rig's link, so the 120 requests
		// arrive in two.
		var named []isis.LSPEntry
		for k := range 120 {
			named = append(named, isis.LSPEntry{
				RemainingLifetime: 1000 * time.Second,
				ID:                isis.LSPID{SystemID: isis.SystemID{0, 0, 0, 1, byte(k >> 8), byte(k)}},
				SequenceNumber:    1,
				Checksum:          0x1234,
			})
		}

		inject(t, r.far[0].tr,
			mustCSNP(t, endB.sys, named[:60]),
			mustCSNP(t, endB.sys, named[60:]),
		)

		got := r.local[0].sentPSNPs(t)
		if len(got) != 2 {
			t.Fatalf("expected two PSNPs, but sent %d", len(got))
		}

		// The fixed header is 17 octets, six full TLVs take 1452 more, and
		// the 28 octets left hold a TLV of one entry.
		if n := len(got[0]); n != 91 {
			t.Fatalf("unexpected entries in the first PSNP: want 91, got %d", n)
		}

		var want []isis.LSPEntry
		for _, e := range named {
			e.SequenceNumber = 0
			want = append(want, e)
		}

		if d := diff(t, want, slices.Concat(got...)); d != "" {
			t.Fatalf("unexpected requests (-want +got):\n%s", d)
		}
	})
}

// The hello password covers hellos alone, so an authenticated Circuit
// forms its adjacency and then stores and acknowledges an LSP which
// carries no authentication TLV, in a PSNP which carries none either.
func TestInstanceAuthenticatedCircuitStoresUnsignedLSP(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		cfg := instanceRigConfig{
			Auth: &isis.AuthConfig{
				Type: isis.AuthTypeHMACMD5,
				Key:  []byte("secret"),
			},
		}

		r := upInstanceRig(t, cfg, endB)
		defer r.stopFar(t)
		defer r.stop(t)

		lsp := mustEncode(t, testLSP(endB.sys, 5))
		inject(t, r.far[0].tr, lsp)

		// sentPSNP requires every TLV to be an LSP entries TLV.
		if d := diff(t, []isis.LSPEntry{entryOf(t, lsp, 1199*time.Second)}, r.local[0].sentPSNP(t)); d != "" {
			t.Fatalf("unexpected PSNP entries (-want +got):\n%s", d)
		}

		if got := lsdb(t, r.i, isis.Level2); len(got) != 1 {
			t.Fatalf("expected the database to hold the LSP, but it holds %+v", got)
		}
	})
}

// A stored LSP expires at its deadline through the Instance's own loop,
// which wakes for it unprompted, and the database then shows the purge
// it became until the purge is deleted a zero age lifetime later.
func TestInstanceExpiresLSP(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		h := newRecordHandler()
		r := upInstanceRig(t, instanceRigConfig{Logger: slog.New(h)}, endB)
		defer r.stopFar(t)
		defer r.stop(t)

		l := testLSP(endB.sys, 5)
		l.RemainingLifetime = 10 * time.Second

		lsp := mustEncode(t, l)
		start := time.Now()
		inject(t, r.far[0].tr, lsp)

		// The LSP expires one second before its lifetime runs out, and
		// nothing but the loop's own timer is there to notice.
		rec := h.wait(t, "LSP expired")
		if want := start.Add(9 * time.Second); !rec.Time.Equal(want) {
			t.Fatalf("unexpected expiry time: want %q, got %q", want, rec.Time)
		}

		purge := parsedLSP(t, lsp, 0)
		purge.TLVs = nil
		wantLSDB(t, r.i, isis.Level2, []*isis.LSP{purge})

		time.Sleep(time.Until(start.Add(69*time.Second - 1*time.Nanosecond)))
		wantLSDB(t, r.i, isis.Level2, []*isis.LSP{purge})

		time.Sleep(1 * time.Nanosecond)
		wantLSDB(t, r.i, isis.Level2, nil)
	})
}

// LSDB returns every LSP in ascending LSPID order, as copies the caller
// may change without changing the database, each with its remaining
// lifetime as of the call.
func TestInstanceLSDB(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := upInstanceRig(t, instanceRigConfig{}, endB)
		defer r.stopFar(t)
		defer r.stop(t)

		lsps := [][]byte{
			mustEncode(t, testLSP(sysID(6), 1)),
			mustEncode(t, testLSP(sysID(4), 2)),
			mustEncode(t, testLSP(sysID(5), 3)),
		}

		start := time.Now()
		inject(t, r.far[0].tr, lsps...)
		synctest.Wait()

		time.Sleep(time.Until(start.Add(10 * time.Second)))

		want := []*isis.LSP{
			parsedLSP(t, lsps[1], 1189*time.Second),
			parsedLSP(t, lsps[2], 1189*time.Second),
			parsedLSP(t, lsps[0], 1189*time.Second),
		}

		got := lsdb(t, r.i, isis.Level2)
		if d := diff(t, want, got); d != "" {
			t.Fatalf("unexpected LSPs (-want +got):\n%s", d)
		}

		for _, l := range got {
			l.SequenceNumber++
			l.TLVs[0].Value[0] ^= 0xff
			l.TLVs = append(l.TLVs, isis.TLV{Type: isis.TLVPadding})
		}

		wantLSDB(t, r.i, isis.Level2, want)
	})
}

func TestInstanceLSDBErrors(t *testing.T) {
	t.Parallel()

	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name  string
		setup func(t *testing.T, i *isis.Instance)
		ctx   context.Context
		level isis.Level
		err   string
	}{
		{
			name:  "before run",
			level: isis.Level2,
			err:   "isis: instance is not running",
		},
		{
			// An Instance with no Circuits returns from Run at once on a
			// canceled context, which leaves it having run.
			name: "after run",
			setup: func(t *testing.T, i *isis.Instance) {
				if err := i.Run(canceled); !errors.Is(err, context.Canceled) {
					t.Fatalf("unexpected run error: %v", err)
				}
			},
			level: isis.Level2,
			err:   "isis: instance is not running",
		},
		{
			name:  "a level the instance does not run",
			level: isis.Level1,
			err:   "isis: instance does not run Level 1",
		},
		{
			name:  "a level which does not exist",
			level: 3,
			err:   "isis: level 3 is neither Level 1 nor Level 2",
		},
		{
			name:  "a context already ended",
			ctx:   canceled,
			level: isis.Level2,
			err:   "context canceled",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			i := newInstance(t)
			if tt.setup != nil {
				tt.setup(t, i)
			}

			ctx := tt.ctx
			if ctx == nil {
				ctx = t.Context()
			}

			lsps, err := i.LSDB(ctx, tt.level)
			if err == nil {
				t.Fatalf("expected an error, but got %+v", lsps)
			}

			if err.Error() != tt.err {
				t.Fatalf("unexpected error: want %q, got %q", tt.err, err)
			}
		})
	}
}

// An Instance with no Circuits still serves LSDB while it runs, with an
// empty database.
func TestInstanceLSDBWithoutCircuits(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		i := newInstance(t)

		var r runner
		r.start(t, i.Run)
		defer r.stop(t)

		// Run must have taken the Instance before it counts as running.
		synctest.Wait()
		wantLSDB(t, i, isis.Level2, nil)
	})
}

// Two Circuits on one Instance feed one database. An LSP stored through
// one Circuit is the same LSP to the other, which acknowledges it again
// rather than storing it twice.
func TestInstanceCircuitsShareLSDB(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := upInstanceRig(t, instanceRigConfig{}, endB, endC)
		defer r.stopFar(t)
		defer r.stop(t)

		x := mustEncode(t, testLSP(endB.sys, 5))
		y := mustEncode(t, testLSP(endC.sys, 6))

		start := time.Now()
		inject(t, r.far[0].tr, x)
		inject(t, r.far[1].tr, y, x)

		if d := diff(t, []isis.LSPEntry{entryOf(t, x, 1199*time.Second)}, r.local[0].sentPSNP(t)); d != "" {
			t.Fatalf("circuit 0: unexpected PSNP entries (-want +got):\n%s", d)
		}

		want := []isis.LSPEntry{
			entryOf(t, x, 1199*time.Second),
			entryOf(t, y, 1199*time.Second),
		}

		if d := diff(t, want, r.local[1].sentPSNP(t)); d != "" {
			t.Fatalf("circuit 1: unexpected PSNP entries (-want +got):\n%s", d)
		}

		time.Sleep(time.Until(start.Add(3 * time.Second)))
		wantLSDB(t, r.i, isis.Level2, []*isis.LSP{
			parsedLSP(t, x, 1196*time.Second),
			parsedLSP(t, y, 1196*time.Second),
		})
	})
}

// allOnesLSPID is the last LSPID, which ends a CSNP's range when it
// describes a whole database.
var allOnesLSPID = isis.LSPID{
	SystemID:   isis.SystemID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	Pseudonode: 0xff,
	Fragment:   0xff,
}

// upInstanceRig builds an Instance rig shaped by cfg and waits for every
// adjacency to be Up at both ends, with the taps drained, so what the
// test reads from them follows its own PDUs.
func upInstanceRig(t *testing.T, cfg instanceRigConfig, fars ...end) *instanceRig {
	t.Helper()

	r := newInstanceRigWith(t, cfg, fars...)
	for k := range r.local {
		r.local[k].waitAdjacency(t, isis.AdjacencyUp)
		r.far[k].waitAdjacency(t, isis.AdjacencyUp)
	}

	synctest.Wait()
	for _, n := range r.local {
		n.drainTap()
	}

	return r
}

// sysID returns the system ID 0000.0000.00xx for the final octet x.
func sysID(x byte) isis.SystemID { return isis.SystemID{0, 0, 0, 0, 0, x} }

// testLSP returns a live Level 2 LSP of the system sys, fragment zero,
// with sequence number seq and the full lifetime an originator gives,
// carrying a dynamic hostname TLV.
func testLSP(sys isis.SystemID, seq uint32) *isis.LSP {
	return &isis.LSP{
		Level:             isis.Level2,
		RemainingLifetime: 1200 * time.Second,
		ID:                isis.LSPID{SystemID: sys},
		SequenceNumber:    seq,
		Flags:             isis.LSPFlags(0).WithISType(isis.ISTypeLevel2),
		TLVs: []isis.TLV{{
			Type:  isis.TLVDynamicHostname,
			Value: []byte("test"),
		}},
	}
}

// unknownEntry returns an LSP entry for an LSP no test stores, which a
// sequence numbers PDU an Instance accepts would request.
func unknownEntry() isis.LSPEntry {
	return isis.LSPEntry{
		RemainingLifetime: 1000 * time.Second,
		ID:                isis.LSPID{SystemID: sysID(9)},
		SequenceNumber:    1,
		Checksum:          0x1234,
	}
}

// mustEncode encodes p, one PDU, or fails the test.
func mustEncode(t *testing.T, p encoding.BinaryAppender) []byte {
	t.Helper()

	b, err := p.AppendBinary(nil)
	if err != nil {
		t.Fatalf("failed to encode %T: %v", p, err)
	}

	return b
}

// mustCSNP encodes a Level 2 CSNP from source spanning every LSPID and
// listing es.
func mustCSNP(t *testing.T, source isis.SystemID, es []isis.LSPEntry) []byte {
	t.Helper()

	return mustEncode(t, &isis.CSNP{
		Level:    isis.Level2,
		SourceID: source,
		End:      allOnesLSPID,
		TLVs:     entriesTLVs(t, es),
	})
}

// mustPSNP encodes a Level 2 PSNP from source listing es.
func mustPSNP(t *testing.T, source isis.SystemID, es []isis.LSPEntry) []byte {
	t.Helper()

	return mustEncode(t, &isis.PSNP{
		Level:    isis.Level2,
		SourceID: source,
		TLVs:     entriesTLVs(t, es),
	})
}

// entriesTLVs builds the LSP entries TLVs listing es, 15 to a TLV.
func entriesTLVs(t *testing.T, es []isis.LSPEntry) []isis.TLV {
	t.Helper()

	var tlvs []isis.TLV
	for chunk := range slices.Chunk(es, 15) {
		tlv, err := isis.LSPEntriesTLV(chunk)
		if err != nil {
			t.Fatalf("failed to build LSP entries TLV: %v", err)
		}

		tlvs = append(tlvs, tlv)
	}

	return tlvs
}

// parsedLSP parses b, an encoded LSP, as LSDB would return it with
// remaining lifetime life.
func parsedLSP(t *testing.T, b []byte, life time.Duration) *isis.LSP {
	t.Helper()

	l, err := isis.ParseLSP(b)
	if err != nil {
		t.Fatalf("failed to parse LSP: %v", err)
	}

	l.RemainingLifetime = life
	return l
}

// entryOf returns the LSP entry describing b, an encoded LSP, with
// remaining lifetime life.
func entryOf(t *testing.T, b []byte, life time.Duration) isis.LSPEntry {
	t.Helper()

	l := parsedLSP(t, b, life)
	return isis.LSPEntry{
		RemainingLifetime: life,
		ID:                l.ID,
		SequenceNumber:    l.SequenceNumber,
		Checksum:          l.Checksum,
	}
}

// inject sends each of pdus from the far end of a link, as the neighbor
// there would.
func inject(t *testing.T, tr *memTransport, pdus ...[]byte) {
	t.Helper()

	for _, b := range pdus {
		if err := tr.WritePDU(isis.AllISs(), b); err != nil {
			t.Fatalf("failed to write PDU: %v", err)
		}
	}
}

// lsdb returns the Level l database of i, failing the test on an error.
func lsdb(t *testing.T, i *isis.Instance, l isis.Level) []*isis.LSP {
	t.Helper()

	lsps, err := i.LSDB(t.Context(), l)
	if err != nil {
		t.Fatalf("failed to read the %s database: %v", l, err)
	}

	return lsps
}

// wantLSDB requires the Level l database of i to be want.
func wantLSDB(t *testing.T, i *isis.Instance, l isis.Level, want []*isis.LSP) {
	t.Helper()

	if d := diff(t, want, lsdb(t, i, l)); d != "" {
		t.Fatalf("unexpected %s database (-want +got):\n%s", l, d)
	}
}

// sentPSNP waits for the next PSNP this node sends and returns its
// entries, requiring the PSNP to come from endA with a zero source
// circuit ID and to carry nothing but LSP entries TLVs.
func (n *node) sentPSNP(t *testing.T) []isis.LSPEntry {
	t.Helper()

	for {
		select {
		case te := <-n.pduC:
			if te.Event.Direction == isis.DirectionSent && te.Event.Header.Type == isis.PDUL2PartialSequence {
				return psnpEntries(t, te.Event.Raw)
			}
		case <-time.After(timeout):
			t.Fatal("timed out waiting for a sent PSNP")
			return nil
		}
	}
}

// sentPSNPs waits for the next PSNP this node sends and returns the
// entries of every PSNP it sent at that same firing, one slice per PSNP.
func (n *node) sentPSNPs(t *testing.T) [][]isis.LSPEntry {
	t.Helper()

	out := [][]isis.LSPEntry{n.sentPSNP(t)}

	// The rest went out on the same wakeup, so they are in the tap once
	// the Instance is idle again, with no time passed.
	synctest.Wait()
	for _, te := range n.tapped() {
		if te.Event.Direction == isis.DirectionSent && te.Event.Header.Type == isis.PDUL2PartialSequence {
			out = append(out, psnpEntries(t, te.Event.Raw))
		}
	}

	return out
}

// psnpEntries parses b, a PSNP endA sent, and returns its entries,
// requiring it to fit the rig's link.
func psnpEntries(t *testing.T, b []byte) []isis.LSPEntry {
	t.Helper()

	if len(b) > linkPDULength {
		t.Fatalf("PSNP is %d octets, over the link's %d", len(b), linkPDULength)
	}

	p, err := isis.ParsePSNP(b)
	if err != nil {
		t.Fatalf("failed to parse PSNP: %v", err)
	}

	if p.SourceID != endA.sys || p.SourceCircuitID != 0 {
		t.Fatalf("unexpected PSNP source: want %q circuit 0, got %q circuit %d", endA.sys, p.SourceID, p.SourceCircuitID)
	}

	var es []isis.LSPEntry
	for _, tlv := range p.TLVs {
		if tlv.Type != isis.TLVLSPEntries {
			t.Fatalf("unexpected PSNP TLV: want %q, got %q", isis.TLVLSPEntries, tlv.Type)
		}

		tes, err := tlv.LSPEntries()
		if err != nil {
			t.Fatalf("failed to parse LSP entries TLV: %v", err)
		}

		es = append(es, tes...)
	}

	return es
}

// A recordHandler is a slog.Handler which keeps every record, for a test
// which waits on what an Instance logs.
type recordHandler struct {
	recC chan slog.Record
}

var _ slog.Handler = (*recordHandler)(nil)

// newRecordHandler returns a recordHandler which keeps records at every
// level.
func newRecordHandler() *recordHandler {
	return &recordHandler{recC: make(chan slog.Record, 64)}
}

func (h *recordHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *recordHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *recordHandler) WithGroup(string) slog.Handler            { return h }

func (h *recordHandler) Handle(_ context.Context, r slog.Record) error {
	// A handler runs on the goroutine running the Instance, so a full
	// channel drops rather than stalling it.
	select {
	case h.recC <- r.Clone():
	default:
	}

	return nil
}

// wait waits for the next record whose message is msg. It waits longer
// than the rig's timeout, since what it waits on may be a deadline a
// test set itself, but in a synctest bubble the wait is fake time.
func (h *recordHandler) wait(t *testing.T, msg string) slog.Record {
	t.Helper()

	for {
		select {
		case r := <-h.recC:
			if r.Message == msg {
				return r
			}
		case <-time.After(1 * time.Hour):
			t.Fatalf("timed out waiting for log %q", msg)
			return slog.Record{}
		}
	}
}
