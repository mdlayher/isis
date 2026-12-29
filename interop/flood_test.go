//go:build interop && linux

package interop

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/mdlayher/frrtest"
	"github.com/mdlayher/isis"
)

// resendHellos is how many of FRR's hellos must arrive after this end
// acknowledges an LSP, with no resend of it, for the test to conclude FRR
// stopped resending. FRR retransmits an unacknowledged LSP every five
// seconds, which spans about six of its one second hellos, so a dozen
// spans two retransmissions.
const resendHellos = 12

func TestFRRLSDBConverges(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()

	// Once the adjacency is Up, FRR's CSNP names its LSP, the Instance
	// requests it, and stores and acknowledges what FRR sends. Its
	// database then holds what FRR's does: the same LSPs, at the same
	// sequence numbers, with the same checksums.
	f := startFRR(ctx, t, defaultFRRConfig())
	h := startHost(ctx, t, f, hostConfig{Instance: true})

	h.waitAdjacency(ctx, t, isis.AdjacencyUp)
	awaitConverged(ctx, t, f, h)
}

func TestFRRStopsResendingAcknowledgedLSP(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()

	// FRR resends an LSP on a point to point circuit until it hears an
	// acknowledgement. Once this end's PSNP has acknowledged a version of
	// FRR's LSP, FRR never sends that version again. A resend already in
	// flight as the acknowledgement left is allowed for: only one which
	// arrives two of FRR's hellos later, when FRR has had the
	// acknowledgement for at least a second, counts.
	f := startFRR(ctx, t, defaultFRRConfig())
	h := startHost(ctx, t, f, hostConfig{Instance: true})

	h.waitAdjacency(ctx, t, isis.AdjacencyUp)

	type version struct {
		id  isis.LSPID
		seq uint32
	}

	var (
		hellos   int
		lastAck  = -1
		received = make(map[version]bool)
		acked    = make(map[version]int)
	)

	for lastAck < 0 || hellos-lastAck < resendHellos {
		var e isis.PDUEvent
		select {
		case e = <-h.pduC:
		case <-ctx.Done():
			t.Fatalf("timed out after %d hellos, the last acknowledgement at hello %d: %v", hellos, lastAck, ctx.Err())
		}

		switch {
		case isReceivedHello(e):
			hellos++
		case e.Direction == isis.DirectionReceived && e.Header.Type == isis.PDUL2LinkState:
			l, err := isis.ParseLSP(e.Raw)
			if err != nil {
				t.Fatalf("failed to parse an LSP FRR sent: %v", err)
			}

			v := version{
				id:  l.ID,
				seq: l.SequenceNumber,
			}

			if at, ok := acked[v]; ok && hellos-at >= 2 {
				t.Fatalf("FRR resent %s sequence number %#x at hello %d, acknowledged at hello %d", v.id, v.seq, hellos, at)
			}

			received[v] = true
		case e.Direction == isis.DirectionSent && e.Header.Type == isis.PDUL2PartialSequence:
			for _, en := range psnpEntries(t, e.Raw) {
				v := version{
					id:  en.ID,
					seq: en.SequenceNumber,
				}

				if _, ok := acked[v]; !ok && received[v] {
					acked[v] = hellos
					lastAck = hellos
				}
			}
		}
	}
}

func TestFRRLSPChangeReachesLSDB(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()

	// Setting FRR's overload bit changes its LSP, which FRR originates
	// again at the next sequence number. The new version reaches the
	// Instance's database, overload flag and all, and the two databases
	// agree again.
	cfg := defaultFRRConfig()
	cfg.LSPGenInterval = 1

	f := startFRR(ctx, t, cfg)
	h := startHost(ctx, t, f, hostConfig{Instance: true})

	h.waitAdjacency(ctx, t, isis.AdjacencyUp)
	before := frrLSP(t, awaitConverged(ctx, t, f, h))

	f.Configure(t, "router isis lab", "set-overload-bit")

	if err := f.Poll(ctx, func() error {
		lsps := hostLSDB(ctx, t, h)
		l := frrLSP(t, lsps)
		if l.SequenceNumber <= before.SequenceNumber || !l.Flags.Has(isis.LSPOverload) {
			return fmt.Errorf("the database holds FRR's LSP at sequence number %#x with flags %s", l.SequenceNumber, l.Flags)
		}

		if d := diff(t, frrLSDB(t, f), dbEntries(t, lsps)); d != "" {
			return fmt.Errorf("the databases differ (-FRR +host):\n%s", d)
		}

		return nil
	}); err != nil {
		t.Fatalf("FRR's changed LSP never reached the database: %v", err)
	}
}

// awaitConverged polls until h's Instance holds the same Level 2
// database as f, holding FRR's own LSP at least, and returns h's
// database, failing t if ctx ends first.
func awaitConverged(ctx context.Context, t *testing.T, f *frrtest.Instance, h *host) []*isis.LSP {
	t.Helper()

	var lsps []*isis.LSP
	if err := f.Poll(ctx, func() error {
		lsps = hostLSDB(ctx, t, h)
		if len(lsps) == 0 {
			return errors.New("the host's database is empty")
		}

		if d := diff(t, frrLSDB(t, f), dbEntries(t, lsps)); d != "" {
			return fmt.Errorf("the databases differ (-FRR +host):\n%s", d)
		}

		return nil
	}); err != nil {
		t.Fatalf("the databases never converged: %v", err)
	}

	return lsps
}

// hostLSDB returns the Level 2 database of h's Instance.
func hostLSDB(ctx context.Context, t *testing.T, h *host) []*isis.LSP {
	t.Helper()

	lsps, err := h.i.LSDB(ctx, isis.Level2)
	if err != nil {
		t.Fatalf("failed to read the host's database: %v", err)
	}

	return lsps
}

// frrLSP returns FRR's own LSP, fragment zero, from lsps.
func frrLSP(t *testing.T, lsps []*isis.LSP) *isis.LSP {
	t.Helper()

	_, id, err := isis.ParseNET(frrNET)
	if err != nil {
		t.Fatalf("failed to parse the FRR NET: %v", err)
	}

	for _, l := range lsps {
		if l.ID == (isis.LSPID{SystemID: id}) {
			return l
		}
	}

	t.Fatalf("the database holds no LSP of FRR's: %+v", lsps)
	return nil
}

// psnpEntries returns the LSP entries of b, a PSNP this end sent.
func psnpEntries(t *testing.T, b []byte) []isis.LSPEntry {
	t.Helper()

	p, err := isis.ParsePSNP(b)
	if err != nil {
		t.Fatalf("failed to parse a PSNP this end sent: %v", err)
	}

	var es []isis.LSPEntry
	for _, tlv := range p.TLVs {
		if tlv.Type != isis.TLVLSPEntries {
			continue
		}

		tes, err := tlv.LSPEntries()
		if err != nil {
			t.Fatalf("failed to parse the LSP entries of a PSNP this end sent: %v", err)
		}

		es = append(es, tes...)
	}

	return es
}
