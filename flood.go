package isis

import (
	"context"
	"log/slog"
	"time"
)

// A flooder is an Instance's flooding: the link state database of each
// level it runs, and the rules of ISO 10589 clause 7.3.15 which take what
// its Circuits receive into them. The Instance builds one and hands it to
// every Circuit it adds. A Circuit running alone has none.
//
// The flooder decides and each Circuit records: what a Circuit owes its
// neighbor is that Circuit's own state, which the flooder changes only
// through the Circuit's methods. Like an lsdb, a flooder is not safe for
// concurrent use, and is called only from the goroutine running the
// Instance.
type flooder struct {
	// sys is the Instance's own system ID.
	sys SystemID
	log *slog.Logger

	// dbs holds the lsdb of each level, indexed by levelIndex, and nil for
	// a level the Instance does not run.
	dbs [2]*lsdb
}

// newFlooder returns a flooder for the system sys running levels, with an
// empty lsdb for each.
func newFlooder(sys SystemID, levels LevelSet, log *slog.Logger) (*flooder, error) {
	f := &flooder{
		sys: sys,
		log: log,
	}

	for _, l := range []Level{Level1, Level2} {
		if !levels.Has(l) {
			continue
		}

		db, err := newLSDB(l)
		if err != nil {
			return nil, err
		}

		f.dbs[levelIndex(l)] = db
	}

	return f, nil
}

// db returns the lsdb of level l, or nil when the Instance does not run
// it.
func (f *flooder) db(l Level) *lsdb { return f.dbs[levelIndex(l)] }

// expire ages every lsdb at time now, as the lsdb requires before any
// other call once its deadline has come.
func (f *flooder) expire(ctx context.Context, now time.Time) {
	for _, db := range f.dbs {
		if db == nil {
			continue
		}

		for _, s := range db.expire(now) {
			f.expired(ctx, s)
		}
	}
}

// expired handles one purge expire made of an LSP whose remaining
// lifetime ran out. ISO 10589 clause 7.3.16.4 floods such a purge on
// every Circuit. This Instance sends no LSP, so the purge is logged and
// goes no further.
func (f *flooder) expired(ctx context.Context, s *storedLSP) {
	if f.log.Enabled(ctx, slog.LevelDebug) {
		f.log.Debug("LSP expired", "lsp", s.lsp.ID.String(), "seq", s.lsp.SequenceNumber)
	}
}

// nextDeadline returns the earliest deadline of any lsdb, or false when
// every lsdb is empty.
func (f *flooder) nextDeadline() (time.Time, bool) {
	var (
		next time.Time
		ok   bool
	)

	for _, db := range f.dbs {
		if db == nil {
			continue
		}

		if d, dok := db.nextDeadline(); dok && (!ok || d.Before(next)) {
			next, ok = d, true
		}
	}

	return next, ok
}

// receiveLSP takes l, parsed from b and received at time now by c from a
// neighbor c holds an Up adjacency with at l's level, into l's lsdb, and
// has c acknowledge it as ISO 10589 clause 7.3.15.1 e and clause 7.3.16.4
// require of a point to point Circuit:
//
//   - A newer LSP is stored and acknowledged.
//   - The same LSP is acknowledged again, since the neighbor resends
//     until it hears an acknowledgement.
//   - A purge of an LSP the lsdb does not hold is acknowledged as it
//     arrived, and not stored.
//   - An older LSP, and one whose checksum conflicts with the copy held,
//     is not acknowledged. Clause 7.3.16 answers both by sending the
//     copy held, which is a purge after a conflict, and this Instance
//     sends no LSP.
//
// An LSP the lsdb refuses, such as one with sequence number zero, is an
// error, and c acknowledges nothing.
func (f *flooder) receiveLSP(now time.Time, c *Circuit, l *LSP, b []byte) error {
	v, s, err := f.db(l.Level).offer(now, l, b)
	if err != nil {
		return err
	}

	switch v {
	case lspNewer, lspSame:
		c.queuePSNP(now, l.Level, s.entry(now))
	case lspNotHeld:
		c.queuePSNP(now, l.Level, LSPEntry{
			ID:             l.ID,
			SequenceNumber: l.SequenceNumber,
			Checksum:       l.Checksum,
		})
	}

	return nil
}

// receiveEntries compares es, the LSP entries of one sequence numbers
// PDU of level received at time now by c from its Up neighbor, to the
// lsdb of level, and has c request each LSP the neighbor holds a newer
// copy of, as ISO 10589 clause 7.3.15.2 b requires:
//
//   - An entry for an LSP the lsdb does not hold is requested when its
//     remaining lifetime, checksum, and sequence number are all nonzero
//     and it names another system's LSP.
//   - A newer entry is requested, and so is one whose checksum conflicts
//     with the copy held: an entry cannot show which copy is damaged, so
//     the conflict is settled when the LSP itself arrives.
//   - The same or an older entry asks nothing of this Instance, which
//     sends no LSP.
func (f *flooder) receiveEntries(now time.Time, c *Circuit, level Level, es []LSPEntry) {
	db := f.db(level)
	for _, e := range es {
		switch v, _ := db.compare(now, e); v {
		case lspNotHeld:
			if e.RemainingLifetime == 0 || e.Checksum == 0 || e.SequenceNumber == 0 || e.ID.SystemID == f.sys {
				continue
			}
		case lspNewer, lspConflict:
		default:
			continue
		}

		// A request is the entry with sequence number zero, which is
		// older than any copy the neighbor holds.
		c.queuePSNP(now, level, LSPEntry{
			RemainingLifetime: e.RemainingLifetime,
			ID:                e.ID,
			Checksum:          e.Checksum,
		})
	}
}

// snapshot returns a copy of every LSP the lsdb of level holds at time
// now, in ascending LSPID order, or nil when the Instance does not run
// level. An empty lsdb returns nil too.
func (f *flooder) snapshot(now time.Time, level Level) []*LSP {
	db := f.db(level)
	if db == nil {
		return nil
	}

	var lsps []*LSP
	for s := range db.all() {
		lsps = append(lsps, s.snapshot(now))
	}

	return lsps
}

// levelIndex returns the index of l, which must be Level1 or Level2, in
// an array holding one value per level.
func levelIndex(l Level) int { return int(l) - 1 }
