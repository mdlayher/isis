package isis

import (
	"encoding/binary"
	"fmt"
	"iter"
	"slices"
	"time"
)

// An lspVerdict is how a received LSP, or an LSP entry from a sequence
// numbers PDU, relates to the copy an lsdb holds of the LSP it names. Each
// verdict reads from the received side: lspNewer means the received LSP
// is the newer one. The zero value is not valid.
type lspVerdict uint8

// The verdicts.
const (
	_ lspVerdict = iota

	// lspNewer reports that the received LSP is newer than the copy held,
	// or that no copy is held and the received LSP is live. An offered
	// LSP is stored, replacing the copy held.
	lspNewer

	// lspSame reports that the received LSP and the copy held are the
	// same version: equal sequence numbers, and either both live with
	// equal checksums or both purges, whatever their checksums.
	lspSame

	// lspOlder reports that the copy held is newer than the received LSP.
	lspOlder

	// lspConflict reports equal sequence numbers on a live received LSP
	// and a live copy held, with different checksums. ISO 10589 clause
	// 7.3.16.2 treats the LSP as expired, so an offer strips the copy
	// held to a purge.
	lspConflict

	// lspNotHeld reports that the lsdb holds no copy of the LSP: an
	// offered purge, which is not stored, or an LSP entry of any kind.
	// An offered live LSP the lsdb does not hold is lspNewer instead.
	lspNotHeld
)

// String returns the name of an lspVerdict.
func (v lspVerdict) String() string {
	switch v {
	case lspNewer:
		return "newer"
	case lspSame:
		return "same"
	case lspOlder:
		return "older"
	case lspConflict:
		return "conflict"
	case lspNotHeld:
		return "not held"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(v))
	}
}

// The lifetimes of ISO 10589 clause 7.3.21 which age an lsdb.
const (
	// maxAge is the remaining lifetime an originator gives an LSP, and how
	// long an lsdb keeps a purge it makes on a conflict, as ISO 10589
	// clause 7.3.16.4 keeps a purge a system initiates on an LSP which
	// had not expired.
	maxAge = 1200 * time.Second

	// zeroAgeLifetime is how long an lsdb keeps an LSP it expired, or a
	// purge it received and stored.
	zeroAgeLifetime = 60 * time.Second
)

// A storedLSP is one LSP an lsdb holds. Storing a newer copy or purging
// one replaces the storedLSP instead of editing it. The one exception is
// the remaining lifetime field of raw, which octets rewrites in place.
type storedLSP struct {
	// raw is the lsdb's own copy of the LSP's octets, exactly one PDU
	// long. An LSP is relayed byte for byte, so these octets, not a
	// re-encoding of lsp, are what goes out to a neighbor.
	raw []byte

	// lsp is raw parsed, its TLVs aliasing raw. Its RemainingLifetime is
	// the one received, whatever raw reads since.
	lsp *LSP

	// expires is the instant the LSP's remaining lifetime runs out,
	// computed when it was stored. For a purge it is the instant the
	// purge was stored or made.
	expires time.Time

	// due is the instant at which expire acts on the entry. A live LSP
	// expires one second before its remaining lifetime runs out, the
	// first instant less than a whole second is left to send, and a purge
	// is deleted at the end of the period the lsdb keeps it.
	due time.Time
}

// remainingLifetime returns the remaining lifetime of the LSP s holds at
// time now, as this system reports it to a neighbor, in an LSP sent or an
// LSP entry. ISO 10589 clause 7.3.16.3 requires the remaining lifetime to
// have dropped by at least one before an LSP is passed on, so a second
// counts as spent the moment it starts: the result is the time left
// rounded up to whole seconds, less one. That holds at the instant the
// LSP was stored too, which reads one less than it arrived with. A purge
// reads zero.
func (s *storedLSP) remainingLifetime(now time.Time) time.Duration {
	if s.lsp.RemainingLifetime == 0 {
		return 0
	}

	// A live LSP reads at least one second until its deadline, when
	// expire purges it. One at or past its deadline, which only an owner
	// that has not yet called expire can hold, reads one rather than zero,
	// since zero would make it a purge.
	left := max((s.expires.Sub(now)-1*time.Nanosecond)/time.Second, 1)
	return left * time.Second
}

// entry returns the LSP entry which describes the LSP s holds at time
// now, with its remaining lifetime as remainingLifetime reports it.
func (s *storedLSP) entry(now time.Time) LSPEntry {
	return LSPEntry{
		RemainingLifetime: s.remainingLifetime(now),
		ID:                s.lsp.ID,
		SequenceNumber:    s.lsp.SequenceNumber,
		Checksum:          s.lsp.Checksum,
	}
}

// octets returns the octets to send of the LSP s holds at time now: the
// lsdb's own copy, with the remaining lifetime field written in place as
// remainingLifetime reports it. The checksum does not cover the remaining
// lifetime, so it still verifies.
//
// The slice is raw itself, so sending costs no allocation. It is valid
// until the next call into the lsdb or into s, either of which may
// rewrite or replace it.
func (s *storedLSP) octets(now time.Time) []byte {
	if s.lsp.RemainingLifetime == 0 {
		return s.raw
	}

	binary.BigEndian.PutUint16(s.raw[lspRemainingLifetimeOff:], uint16(s.remainingLifetime(now)/time.Second))
	return s.raw
}

// snapshot returns a copy of the LSP s holds at time now, for a caller to
// keep: its remaining lifetime as remainingLifetime reports it, and TLVs
// whose values are its own rather than aliases of the lsdb's octets.
func (s *storedLSP) snapshot(now time.Time) *LSP {
	l := *s.lsp
	l.RemainingLifetime = s.remainingLifetime(now)
	l.TLVs = nil
	for _, t := range s.lsp.TLVs {
		l.TLVs = append(l.TLVs, TLV{
			Type:  t.Type,
			Value: slices.Clone(t.Value),
		})
	}

	return &l
}

// purged returns s stripped to a purge at time now, as ISO 10589 clause
// 7.3.16.2 does on a checksum conflict and clause 7.3.16.4 on expiry:
// only the fixed header remains, with zero remaining lifetime, and the
// checksum is left in place. The lsdb keeps the purge for keep from now.
// The octets are a new copy, so s is unchanged.
func (s *storedLSP) purged(now time.Time, keep time.Duration) *storedLSP {
	// Both levels' LSPs share one fixed header length.
	raw := slices.Clone(s.raw[:PDUL1LinkState.fixedHeaderLen()])
	binary.BigEndian.PutUint16(raw[headerLen:], uint16(len(raw)))
	binary.BigEndian.PutUint16(raw[lspRemainingLifetimeOff:], 0)

	lsp := *s.lsp
	lsp.RemainingLifetime = 0
	lsp.TLVs = nil

	return &storedLSP{
		raw:     raw,
		lsp:     &lsp,
		expires: now,
		due:     now.Add(keep),
	}
}

// An lsdb is the link state database of one level: the LSPs an instance
// holds for that level, in ascending LSPID order. It stores what it is
// handed, and knows nothing of Circuits, flooding, authentication, or
// which system it belongs to.
//
// An lsdb is not safe for concurrent use. Its owner calls it from one
// goroutine, and passes the current time to every method which takes it.
// Once the instant nextDeadline reports has come, the owner calls expire
// before any other method, so none of them finds an entry past its
// deadline.
type lsdb struct {
	level Level

	// lsps holds one storedLSP per LSPID, and ids every LSPID in lsps in
	// ascending order, for iteration and ranges. Only insert adds an
	// LSPID and only expire deletes one, each from both, so the two
	// always hold the same set; replacing the copy held of an LSPID
	// already present changes lsps alone.
	lsps map[LSPID]*storedLSP
	ids  []LSPID

	// next is the earliest deadline of any entry, or the zero time when
	// the lsdb is empty. Every change to lsps keeps it exact, so the
	// owner never wakes at an instant when expire has nothing to do.
	next time.Time
}

// newLSDB returns an empty lsdb for level, which must be exactly one of
// Level1 and Level2.
func newLSDB(level Level) (*lsdb, error) {
	switch level {
	case Level1, Level2:
		return &lsdb{
			level: level,
			lsps:  make(map[LSPID]*storedLSP),
		}, nil
	default:
		return nil, fmt.Errorf("isis: LSDB level %d is neither Level 1 nor Level 2", uint8(level))
	}
}

// offer compares l, received at time now and parsed from b, to the copy
// the lsdb holds, and stores it when the verdict is lspNewer. On
// lspConflict, the copy held is stripped to a purge with zero remaining
// lifetime for the caller to flood, which the lsdb keeps for maxAge. A
// purge stored on lspNewer is kept for zeroAgeLifetime. A purge the lsdb
// holds no copy of is lspNotHeld and is not stored, as ISO 10589 clause
// 7.3.16.4 a requires.
//
// The storedLSP is the copy the lsdb holds once the offer is done, or nil
// when it holds none: the received LSP when it was stored, the purge on
// lspConflict, and the copy to send back on lspOlder.
//
// The lsdb copies b when it stores l, so the caller may reuse b once
// offer returns. It does not verify l's checksum or authentication, which
// the caller has done. A remaining lifetime above ISO 10589's maximum
// age is stored as received, since RFC 3719 section 2.1 sets aside the
// rule which rejects it. An LSP of the other level is an error, as is
// sequence number zero, which ISO 10589 clause 7.3.16 reserves as lower
// than any an originator sends.
//
// offer judges the copy held as it is stored, so the owner calls expire
// first once nextDeadline has come: a live copy past its deadline would
// otherwise compare as live, not as the purge it is about to become.
func (db *lsdb) offer(now time.Time, l *LSP, b []byte) (lspVerdict, *storedLSP, error) {
	if l.Level != db.level {
		return 0, nil, fmt.Errorf("isis: %s LSP %s offered to the %s LSDB", l.Level, l.ID, db.level)
	}

	if l.SequenceNumber == 0 {
		return 0, nil, fmt.Errorf("isis: LSP %s carries sequence number 0, which no originator sends", l.ID)
	}

	held, ok := db.lsps[l.ID]
	if !ok {
		if l.RemainingLifetime == 0 {
			return lspNotHeld, nil, nil
		}

		s, err := newStoredLSP(now, b)
		if err != nil {
			return 0, nil, err
		}

		db.insert(l.ID, s)
		return lspNewer, s, nil
	}

	v := compareLSP(held.lsp, l.SequenceNumber, l.Checksum, l.RemainingLifetime)
	switch v {
	case lspNewer:
		s, err := newStoredLSP(now, b)
		if err != nil {
			return 0, nil, err
		}

		db.replace(l.ID, s)
	case lspConflict:
		db.replace(l.ID, held.purged(now, maxAge))
	}

	return v, db.lsps[l.ID], nil
}

// compare reports how e, an LSP entry from a sequence numbers PDU,
// relates to the copy the lsdb holds, under the rules offer applies, and
// returns that copy. It takes the current time as offer does and needs
// none, since the owner calls expire first once nextDeadline has come,
// as it does for offer. It stores nothing, and lspConflict leaves the
// copy held as it is. An entry for an LSP the lsdb does not hold is
// lspNotHeld, whatever its fields. Sequence number zero is how a neighbor
// requests an LSP, and is lspOlder than any copy held.
func (db *lsdb) compare(_ time.Time, e LSPEntry) (lspVerdict, *storedLSP) {
	s := db.lookup(e.ID)
	if s == nil {
		return lspNotHeld, nil
	}

	return compareLSP(s.lsp, e.SequenceNumber, e.Checksum, e.RemainingLifetime), s
}

// lookup returns the copy the lsdb holds of the LSP named id, or nil
// when it holds none.
func (db *lsdb) lookup(id LSPID) *storedLSP {
	return db.lsps[id]
}

// all returns every LSP the lsdb holds, in ascending LSPID order. The
// caller must not offer an LSP to the lsdb while iterating.
func (db *lsdb) all() iter.Seq[*storedLSP] {
	return func(yield func(*storedLSP) bool) {
		for _, id := range db.ids {
			if !yield(db.lsps[id]) {
				return
			}
		}
	}
}

// between returns every LSP the lsdb holds whose LSPID falls from start
// to end inclusive, in ascending LSPID order, as a CSNP's range is drawn.
// A start after end yields nothing. The caller must not offer an LSP to
// the lsdb while iterating.
func (db *lsdb) between(start, end LSPID) iter.Seq[*storedLSP] {
	return func(yield func(*storedLSP) bool) {
		i, _ := slices.BinarySearchFunc(db.ids, start, LSPID.Compare)
		for _, id := range db.ids[i:] {
			if id.Compare(end) > 0 || !yield(db.lsps[id]) {
				return
			}
		}
	}
}

// insert stores s under id, an LSPID the lsdb does not hold. It adds id
// to lsps and ids together, the one place either gains an LSPID.
func (db *lsdb) insert(id LSPID, s *storedLSP) {
	i, _ := slices.BinarySearchFunc(db.ids, id, LSPID.Compare)
	db.ids = slices.Insert(db.ids, i, id)
	db.lsps[id] = s

	if db.next.IsZero() || s.due.Before(db.next) {
		db.next = s.due
	}
}

// replace stores s under id, an LSPID the lsdb holds, in place of the
// copy held, which changes lsps alone. When the copy held had the
// earliest deadline and s does not, replace finds the earliest again
// among every entry.
func (db *lsdb) replace(id LSPID, s *storedLSP) {
	held := db.lsps[id]
	db.lsps[id] = s

	switch {
	case s.due.Before(db.next):
		db.next = s.due
	case held.due.Equal(db.next) && !s.due.Equal(db.next):
		db.next = db.earliest()
	}
}

// earliest returns the earliest deadline of any entry, or the zero time
// when the lsdb is empty, by visiting every entry.
func (db *lsdb) earliest() time.Time {
	var next time.Time
	for _, s := range db.lsps {
		if next.IsZero() || s.due.Before(next) {
			next = s.due
		}
	}

	return next
}

// expire acts at time now on every entry whose deadline has come, and
// returns the purges it made, in ascending LSPID order, for the caller to
// flood on every Circuit.
//
// A live LSP with less than a whole second left is expired as ISO 10589
// clause 7.3.16.4 requires: purged replaces it, and the lsdb keeps the
// purge for zeroAgeLifetime from now. A purge whose period has ended is
// deleted, which expire does not report, since nothing is flooded for it.
// A purge expire makes is never deleted by the same call.
//
// expire does nothing before the instant nextDeadline reports. From
// then, it visits every entry once.
func (db *lsdb) expire(now time.Time) []*storedLSP {
	if db.next.IsZero() || now.Before(db.next) {
		return nil
	}

	var (
		expired []*storedLSP
		next    time.Time
	)

	// Deleting compacts ids in place: each LSPID kept is written back at
	// or before the index it was read from.
	ids := db.ids[:0]
	for _, id := range db.ids {
		s := db.lsps[id]
		if !now.Before(s.due) {
			if s.lsp.RemainingLifetime == 0 {
				delete(db.lsps, id)
				continue
			}

			s = s.purged(now, zeroAgeLifetime)
			db.lsps[id] = s
			expired = append(expired, s)
		}

		ids = append(ids, id)
		if next.IsZero() || s.due.Before(next) {
			next = s.due
		}
	}

	db.ids = ids
	db.next = next
	return expired
}

// nextDeadline returns the earliest instant at which expire has something
// to do, an expiry or a deletion, or false when the lsdb is empty. expire
// called at that instant acts on at least one entry.
func (db *lsdb) nextDeadline() (time.Time, bool) {
	return db.next, !db.next.IsZero()
}

// newStoredLSP copies the one PDU at the start of b, an LSP received at
// time now, and parses the copy so its TLVs alias it.
func newStoredLSP(now time.Time, b []byte) (*storedLSP, error) {
	hdr, err := ParseHeader(b)
	if err != nil {
		return nil, err
	}

	n, err := pduLength(hdr.Type, b)
	if err != nil {
		return nil, err
	}

	raw := slices.Clone(b[:n])
	l, err := ParseLSP(raw)
	if err != nil {
		return nil, err
	}

	s := &storedLSP{
		raw:     raw,
		lsp:     l,
		expires: now.Add(l.RemainingLifetime),
		due:     now.Add(l.RemainingLifetime - 1*time.Second),
	}

	if l.RemainingLifetime == 0 {
		s.due = now.Add(zeroAgeLifetime)
	}

	return s, nil
}

// compareLSP reports how a received LSP or LSP entry, with sequence
// number seq, checksum sum, and remaining lifetime life, relates to ours.
// A purge's checksum is not verified and changes when a relay adds a TLV,
// so it never decides a comparison.
func compareLSP(ours *LSP, seq uint32, sum uint16, life time.Duration) lspVerdict {
	switch {
	case seq > ours.SequenceNumber:
		return lspNewer
	case seq < ours.SequenceNumber:
		return lspOlder
	}

	switch receivedPurge, oursPurge := life == 0, ours.RemainingLifetime == 0; {
	case receivedPurge && oursPurge:
		return lspSame
	case receivedPurge:
		return lspNewer
	case oursPurge:
		return lspOlder
	case sum == ours.Checksum:
		return lspSame
	default:
		return lspConflict
	}
}
