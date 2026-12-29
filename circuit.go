package isis

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"
)

// A Direction is which way a PDU crossed a Circuit. The zero value is not
// valid.
type Direction uint8

// The directions.
const (
	_ Direction = iota
	DirectionReceived
	DirectionSent
)

// String returns the name of a Direction.
func (d Direction) String() string {
	switch d {
	case DirectionReceived:
		return "received"
	case DirectionSent:
		return "sent"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(d))
	}
}

// A PDUEvent reports one PDU crossing a Circuit, for audit and
// diagnostics. Every PDU a Circuit sends or receives is reported once,
// whatever its type, including a received PDU whose common header fails
// validation, a received hello which fails authentication, and a sent PDU
// whose write failed. A PDU which could not be built never reaches the
// link and is not reported.
type PDUEvent struct {
	// Direction is which way the PDU crossed.
	Direction Direction

	// SNPA is the link layer address a received PDU came from, or the
	// destination a sent PDU went to.
	SNPA SNPA

	// Header is the PDU's decoded common header. It is the zero value for
	// a received PDU whose common header failed validation.
	Header Header

	// Raw is the PDU as it crossed the wire. It aliases a buffer the
	// Circuit reuses, so copy it to retain it past the hook's return.
	Raw []byte

	// Err is nil for a PDU which was received or written cleanly. On a
	// received event it is otherwise why the Circuit drops the PDU: the
	// error its common header failed validation with, or an error
	// wrapping ErrAuthentication for a hello which failed authentication.
	// On a sent event it is the Transport's write error, and the PDU may
	// not have reached the link.
	Err error
}

const (
	// defaultHelloInterval is ISISHelloTimer, the pause between hellos on
	// a Circuit (ISO 10589 clause 11.2). FRR's hello-interval defaults to
	// the same three seconds.
	defaultHelloInterval = 3 * time.Second

	// partialSNPInterval is ISO 10589's partialSNPInterval, the pause
	// between the PSNPs a point to point Circuit sends to acknowledge and
	// request LSPs, jittered as the hello interval is.
	partialSNPInterval = 2 * time.Second

	// defaultHoldingMultiplier is ISISHoldingMultiplier: how many hello
	// intervals of silence a neighbor waits before declaring this system
	// down. ISO 10589 uses three on a point to point Circuit and ten on a
	// broadcast one; FRR's hello-multiplier is ten for both, so ten is
	// what interoperates without configuration.
	defaultHoldingMultiplier = 10
)

// A PaddingMode says when a Circuit pads its hellos to the link's full
// PDU size. Padding proves the link carries a full sized PDU before an
// adjacency depends on it (ISO 10589 clause 8.2.3). It is never an
// acceptance test on receipt: RFC 3719 section 6 forbids that, so a
// Circuit accepts an unpadded hello whatever its own mode.
type PaddingMode uint8

// The padding modes.
const (
	// PadAlways pads every hello, which is ISO 10589's behavior.
	PadAlways PaddingMode = iota

	// PadDuringAdjacencyFormation pads until the Circuit holds an
	// adjacency in state Up, which RFC 3719 section 6 recommends.
	PadDuringAdjacencyFormation

	// PadNever sends unpadded hellos.
	PadNever
)

// String returns the name of a PaddingMode.
func (m PaddingMode) String() string {
	switch m {
	case PadAlways:
		return "always"
	case PadDuringAdjacencyFormation:
		return "during adjacency formation"
	case PadNever:
		return "never"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(m))
	}
}

// An Identity is what names one system to its neighbors: its system ID
// and the area addresses it claims. An Instance and the Circuits it
// owns share one.
type Identity struct {
	// SystemID is this system's six octet identifier, unique in the
	// routing domain. It must be nonzero.
	SystemID SystemID

	// AreaAddresses are the areas this system claims, advertised in every
	// hello. At least one is required, since ISO 10589 clause 8.2.4.2
	// compares them on every received hello even where Level 2 makes the
	// comparison moot.
	AreaAddresses []AreaAddress
}

// validate reports whether the Identity names a system: a nonzero system
// ID and at least one area address.
func (id Identity) validate() error {
	if id.SystemID == (SystemID{}) {
		return errors.New("isis: system ID must be nonzero")
	}

	if len(id.AreaAddresses) == 0 {
		return errors.New("isis: at least one area address is required")
	}

	return nil
}

// A CircuitConfig configures a Circuit. Identity, Levels, and Type are
// required and every other field has a default or is optional.
// Configuration is immutable once the Circuit is built.
type CircuitConfig struct {
	// Identity names this system. A Circuit added to an Instance leaves it
	// unset and takes the Instance's.
	Identity

	// Levels is the set of levels the Circuit runs. It is required.
	Levels LevelSet

	// Protocols are the network layer protocols this system routes,
	// advertised in every hello as RFC 1195 section 5.2 requires. Each
	// needs an interface address of its family. The zero value is IPv4
	// and IPv6.
	Protocols []NLPID

	// Type is the kind of link the Circuit attaches to. It must be
	// CircuitPointToPoint. CircuitBroadcast returns an error wrapping
	// errors.ErrUnsupported.
	Type CircuitType

	// HelloInterval is the pause between hellos, reduced by up to a
	// quarter on each transmission so Circuits do not synchronize (ISO
	// 10589 clause 10.1). The zero value is three seconds.
	HelloInterval time.Duration

	// HoldingMultiplier is how many hello intervals of silence a neighbor
	// waits before declaring this system down. The advertised holding
	// time is the product of the two, rounded up to whole seconds and
	// clamped to the wire's 16 bits. The zero value is ten.
	HoldingMultiplier uint8

	// LocalCircuitID is the one octet circuit identifier of ISO 10589
	// clause 9.7, which must be unique among this system's circuits.
	LocalCircuitID uint8

	// ExtendedLocalCircuitID is the four octet circuit identifier of RFC
	// 5303 section 3.1, which a point to point Circuit advertises in its
	// three way adjacency TLV. It is unique on this system and stable for
	// the life of the Circuit. A neighbor learns this system restarted by
	// seeing it change, so the zero value is a random value rather than a
	// fixed one.
	ExtendedLocalCircuitID uint32

	// IPv4Addresses and IPv6Addresses are this end's interface addresses,
	// advertised in every hello. A Circuit advertising IPv4 needs at least
	// one IPv4 address, since RFC 3787 section 10 requires the IPv4 TLV
	// for interoperation, and one advertising IPv6 needs at least one
	// IPv6 address, all link-local, which is what RFC 5308 section 3
	// permits in a hello. A family with no addresses sends no TLV.
	IPv4Addresses, IPv6Addresses []netip.Addr

	// Padding says when the Circuit pads its hellos. The zero value is
	// PadAlways.
	Padding PaddingMode

	// Auth, if set, authenticates the Circuit's hellos: every hello sent
	// carries the authentication TLV, and a received hello which does not
	// verify is reported to OnPDU with an error wrapping
	// ErrAuthentication and dropped. A nil Auth sends no authentication
	// TLV and accepts hellos whether or not they carry one.
	//
	// Auth is ISO 10589's circuit password, which covers hellos alone.
	// Link state and sequence numbers PDUs fall under the area and domain
	// passwords instead, which a Circuit does not hold: it sends them
	// without an authentication TLV, and accepts them whether or not they
	// carry one, as ISO 10589 clause 7.3.15 does when no such password is
	// set.
	Auth *AuthConfig

	// OnAdjacency, if set, is called on each adjacency state change:
	// Initializing, Up, and Down. It is the signal a caller gates
	// forwarding and liveness checks such as a BFD session on, and it
	// carries the neighbor's interface addresses so the caller has the
	// endpoints to dial.
	//
	// The hook runs on the goroutine running the Circuit, its own Run or
	// its Instance's, and must return promptly: a stalled hook stalls the
	// Circuit's hellos and its adjacency's holding timer. A hook which must
	// block does that work on a new goroutine. c names the Circuit which
	// fired, so one hook function may serve many.
	OnAdjacency func(c *Circuit, e AdjacencyEvent)

	// OnPDU, if set, observes every PDU in both directions, for audit and
	// diagnostics. It steers nothing: adjacency logic belongs on
	// OnAdjacency.
	//
	// See OnAdjacency for the hook contract.
	OnPDU func(c *Circuit, e PDUEvent)

	// Logger, if set, records the Circuit starting, adjacency state
	// changes, and the end of a run of authentication failures at Info,
	// the start of such a run at Warn, a hello which cannot be built at
	// Error, and dropped PDUs, failed writes, and a Transport which fails
	// to close at Debug. nil discards everything.
	Logger *slog.Logger
}

// A usableReport is one SetUsable call waiting for the goroutine running
// Run.
type usableReport struct {
	neighbor SystemID
	usable   bool
}

// A Circuit is one system's attachment to a single link: it sends that
// link's hellos over its Transport, forms one adjacency with its neighbor
// and reports its state changes to CircuitConfig.OnAdjacency, and reports
// every PDU in both directions to CircuitConfig.OnPDU. NewCircuit builds
// one and Run runs it, or Instance.AddCircuit builds one which the
// Instance runs.
//
// A Circuit an Instance runs also floods: it hands the LSPs and sequence
// numbers PDUs its neighbor sends to the Instance's link state database,
// and acknowledges and requests LSPs in the PSNPs it sends. A Circuit
// running alone has no database, and drops those PDUs unread.
//
// The fields SetUsable reaches are guarded for any goroutine, a hook
// included. Every other field is owned by the goroutine running the
// Circuit, so a hook touches a Circuit only through SetUsable or by
// comparing its identity.
type Circuit struct {
	t       Transport
	cfg     CircuitConfig
	log     *slog.Logger
	started atomic.Bool

	// usable holds SetUsable reports until the goroutine running the
	// Circuit drains them. usableMu guards it, because SetUsable is called
	// from any goroutine. usableC, with capacity one, wakes that goroutine,
	// and one pending wakeup drains every report queued before it. Its
	// owner supplies it: the Circuit's own, or its Instance's, which every
	// Circuit of the Instance shares.
	usableMu sync.Mutex
	usable   []usableReport
	usableC  chan struct{}

	// helloAt is when the next hello is due.
	helloAt time.Time

	// adj is the adjacency with the neighbor, or nil when there is none.
	// A point to point Circuit holds at most one adjacency.
	adj *adjacency

	// hello is the point to point hello the Circuit sends, built and
	// proven to fit the link by NewCircuit. Only its last TLV, the three
	// way adjacency, changes from one hello to the next.
	hello *PointToPointHello

	// wb is the reused transmit marshal buffer.
	wb []byte

	// authFailing is set from the first received hello which fails
	// authentication until the next which verifies, so the start and the
	// end of a run of failures each log once.
	authFailing bool

	// flood is the flooding of the Instance running the Circuit, or nil
	// for a Circuit running alone.
	flood *flooder

	// psnp holds the entries of the next PSNP of each level, indexed by
	// levelIndex and keyed by LSPID, so the last entry recorded for an
	// LSP is the one sent. An entry may name an LSP the database has
	// since deleted, which costs the neighbor one look up.
	psnp [2]map[LSPID]LSPEntry

	// psnpAt is when the pending PSNPs are due, or the zero time when no
	// entry is pending. The first entry recorded arms it.
	psnpAt time.Time
}

// NewCircuit validates the configuration and produces a Circuit over t.
// Nothing runs until Run, and ownership of t passes only when Run is
// called: a caller which never reaches Run closes t itself.
func NewCircuit(t Transport, c CircuitConfig) (*Circuit, error) {
	return newCircuit(t, c, make(chan struct{}, 1), nil)
}

// newCircuit is NewCircuit with the wakeup channel SetUsable signals
// supplied by the Circuit's owner, and the owning Instance's flooding,
// which is nil for a Circuit running alone.
func newCircuit(t Transport, c CircuitConfig, usableC chan struct{}, flood *flooder) (*Circuit, error) {
	if t == nil {
		return nil, errors.New("isis: a circuit needs a transport")
	}

	if err := c.Identity.validate(); err != nil {
		return nil, err
	}

	if c.Levels == 0 {
		return nil, errors.New("isis: circuit levels are required")
	}

	if c.Levels > Level1And2 {
		return nil, fmt.Errorf("isis: level set %d does not exist", uint8(c.Levels))
	}

	if len(c.Protocols) == 0 {
		c.Protocols = []NLPID{NLPIDIPv4, NLPIDIPv6}
	}

	switch c.Type {
	case 0:
		return nil, errors.New("isis: circuit type is required")
	case CircuitPointToPoint:
	case CircuitBroadcast:
		return nil, fmt.Errorf("isis: %s circuits are not implemented yet: %w", c.Type, errors.ErrUnsupported)
	default:
		return nil, fmt.Errorf("isis: circuit type %d does not exist", uint8(c.Type))
	}

	if c.Padding > PadNever {
		return nil, fmt.Errorf("isis: padding mode %d does not exist", uint8(c.Padding))
	}

	if c.Auth != nil {
		if err := c.Auth.validate(); err != nil {
			return nil, err
		}
	}

	if c.HelloInterval == 0 {
		c.HelloInterval = defaultHelloInterval
	}

	if c.HelloInterval < 0 {
		return nil, fmt.Errorf("isis: hello interval must be positive: %s", c.HelloInterval)
	}

	if c.HoldingMultiplier == 0 {
		c.HoldingMultiplier = defaultHoldingMultiplier
	}

	if n := t.MaxPDULen(); n < headerLen {
		return nil, fmt.Errorf("isis: transport carries %d octets, too few for any PDU", n)
	}

	// RFC 5303 section 3.1 makes the extended local circuit ID the
	// evidence a neighbor uses to notice this system restarted, so a
	// caller which does not choose one gets a value which will differ
	// across restarts.
	for c.ExtendedLocalCircuitID == 0 {
		c.ExtendedLocalCircuitID = rand.Uint32()
	}

	// Configuration is immutable once built, so the slices and the key
	// are the Circuit's own rather than the caller's.
	c.AreaAddresses = slices.Clone(c.AreaAddresses)
	c.Protocols = slices.Clone(c.Protocols)
	c.IPv4Addresses = slices.Clone(c.IPv4Addresses)
	c.IPv6Addresses = slices.Clone(c.IPv6Addresses)
	if c.Auth != nil {
		c.Auth = &AuthConfig{
			Type: c.Auth.Type,
			Key:  bytes.Clone(c.Auth.Key),
		}
	}

	if slices.Contains(c.Protocols, NLPIDIPv4) && len(c.IPv4Addresses) == 0 {
		return nil, errors.New("isis: IPv4 is advertised but no IPv4 address is set")
	}

	if slices.Contains(c.Protocols, NLPIDIPv6) && len(c.IPv6Addresses) == 0 {
		return nil, errors.New("isis: IPv6 is advertised but no IPv6 address is set")
	}

	log := c.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	circuit := &Circuit{
		t:       t,
		cfg:     c,
		log:     log.With("system_id", c.SystemID.String(), "circuit", c.LocalCircuitID),
		usableC: usableC,
		flood:   flood,
	}

	// Build and prove the hello the Circuit sends, so a bad configuration
	// is an error here rather than a failure on every hello.
	if err := circuit.buildHello(); err != nil {
		return nil, err
	}

	return circuit, nil
}

// buildHello builds the Circuit's point to point hello from its
// configuration and proves it encodes within the link's PDU size.
func (c *Circuit) buildHello() error {
	areas, err := AreaAddressesTLV(c.cfg.AreaAddresses)
	if err != nil {
		return err
	}

	protocols, err := ProtocolsSupportedTLV(c.cfg.Protocols)
	if err != nil {
		return err
	}

	c.hello = &PointToPointHello{
		Levels:         c.cfg.Levels,
		SourceID:       c.cfg.SystemID,
		HoldingTime:    c.holdingTime(),
		LocalCircuitID: c.cfg.LocalCircuitID,
	}

	// The authentication TLV leads, and its digest is zero until the whole
	// hello, padding included, is encoded. FRR puts it first as well.
	if c.cfg.Auth != nil {
		auth, err := c.cfg.Auth.placeholderTLV()
		if err != nil {
			return err
		}

		c.hello.TLVs = append(c.hello.TLVs, auth)
	}

	c.hello.TLVs = append(c.hello.TLVs, areas, protocols)

	if len(c.cfg.IPv4Addresses) > 0 {
		v4, err := IPv4InterfaceAddressesTLV(c.cfg.IPv4Addresses)
		if err != nil {
			return err
		}

		c.hello.TLVs = append(c.hello.TLVs, v4)
	}

	if len(c.cfg.IPv6Addresses) > 0 {
		v6, err := IPv6InterfaceAddressesTLV(c.cfg.IPv6Addresses)
		if err != nil {
			return err
		}

		for _, a := range c.cfg.IPv6Addresses {
			if !a.IsLinkLocalUnicast() {
				return fmt.Errorf("isis: IPv6 interface address %s is not link-local", a)
			}
		}

		c.hello.TLVs = append(c.hello.TLVs, v6)
	}

	// RFC 5303 section 3.1 requires the three way adjacency TLV in every
	// point to point hello of a system which implements it. Its slot is
	// last, and appendPointToPointHello fills it before each hello.
	c.hello.TLVs = append(c.hello.TLVs, TLV{})

	// The three way adjacency TLV is ten octets longer once it names a
	// neighbor, so the proof encodes that form: the largest hello the
	// Circuit can send. The neighbor fields are fixed width, so any
	// nonzero neighbor is as long as a real one. Padding never lengthens
	// a hello past the link's PDU size, so the proof holds whatever the
	// padding mode.
	b, err := c.appendPointToPointHello(nil, ThreeWayAdjacency{
		State:                          ThreeWayUp,
		ExtendedLocalCircuitID:         c.cfg.ExtendedLocalCircuitID,
		NeighborSystemID:               SystemID{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		NeighborExtendedLocalCircuitID: math.MaxUint32,
	})
	if err != nil {
		return err
	}

	if n := c.t.MaxPDULen(); len(b) > n {
		return fmt.Errorf("isis: hello is %d octets, more than the transport's %d", len(b), n)
	}

	return nil
}

// Run runs the Circuit until ctx is canceled or its Transport fails: a
// hello at once and another each hello interval after, the RFC 5303 three
// way handshake and holding timer of the adjacency with its neighbor, and
// every PDU in both directions reported to OnPDU. Every exit takes the
// adjacency Down and reports it. Cancellation then sends a last hello
// advertising three way Down, so a neighbor leaves Up at once rather than
// after a holding time (RFC 5303 section 3.2). Every exit closes the
// Transport and waits for the reader goroutine. Nothing retries: a caller
// wanting the Circuit back builds a fresh one.
//
// Run always returns a non-nil error:
//
//   - ctx's error, once canceled. A non-nil ctx.Err() marks a clean
//     shutdown even when a Transport failure raced it.
//   - The Transport's read error, wrapped with the circuit ID.
//   - An error when Run was already called, which touches nothing.
func (c *Circuit) Run(ctx context.Context) error {
	if !c.started.CompareAndSwap(false, true) {
		return errors.New("isis: circuit is already running or has run")
	}

	// The group's context ends when the caller cancels or the reader
	// fails, and Run returns only after Wait has joined the reader.
	eg, egctx := errgroup.WithContext(ctx)
	pduC := make(chan receivedPDU)
	eg.Go(func() error { return c.read(egctx, pduC) })

	// A cancellation sends the last hello before closing the Transport; a
	// failed Transport has nowhere to send it.
	const (
		withFarewell    = true
		withoutFarewell = false
	)

	c.log.Info("circuit running", "levels", c.cfg.Levels)

	// The Circuit greets the link as soon as it runs, and sending that
	// hello schedules the next.
	now := time.Now()
	c.transmit(ctx, now)

	t := time.NewTimer(c.nextDeadline().Sub(now))
	defer t.Stop()

	for {
		// p stays the zero value, which names no Circuit, unless a PDU
		// woke the loop.
		var p receivedPDU

		select {
		case <-egctx.Done():
			// Closing the Transport releases a reader waiting on a read. A
			// cancellation wins a race with a reader failure, whose error
			// is then the teardown's own.
			now = time.Now()
			if err := ctx.Err(); err != nil {
				c.shutdown(ctx, now, withFarewell)
				_ = eg.Wait()
				return err
			}

			c.shutdown(ctx, now, withoutFarewell)
			return eg.Wait()
		case <-t.C:
			// Next tick.
		case <-c.usableC:
			// A liveness report, which step drains below.
		case p = <-pduC:
		}

		// The clock is read once per wakeup, so what receive records, what
		// runDue finds due, and the deadline the timer is rearmed for all
		// name the same instant. Whatever woke the Circuit, anything due
		// runs before it sleeps again.
		now = time.Now()
		c.step(ctx, now, p)
		t.Reset(c.nextDeadline().Sub(now))
	}
}

// SetUsable reports whether the caller's liveness check, such as a BFD
// session over the link, finds neighbor usable on this Circuit.
//
// Reporting a neighbor unusable takes the adjacency with it Down if that
// adjacency is Up: an adjacency forms without waiting on liveness, and
// only a later failure tears it down. The neighbor's next hellos may bring
// the adjacency back through the three way handshake, so a caller which
// starts its liveness check on Up sees a fresh Up to start on. Reporting a
// neighbor usable changes nothing, since usable is the steady state, and a
// report naming a neighbor the Circuit holds no Up adjacency with is
// ignored.
//
// SetUsable never blocks and is safe from any goroutine, a hook included.
// The report applies on the goroutine running the Circuit when it next
// wakes; a report made after that Run has returned is never applied.
func (c *Circuit) SetUsable(neighbor SystemID, usable bool) {
	c.usableMu.Lock()
	c.usable = append(c.usable, usableReport{
		neighbor: neighbor,
		usable:   usable,
	})
	c.usableMu.Unlock()

	select {
	case c.usableC <- struct{}{}:
	default:
		// A wakeup is already pending, and it drains this report too.
	}
}

// A receivedPDU is one PDU a reader handed to the goroutine running its
// Circuit, tagged with that Circuit so one channel can carry the PDUs of
// many.
type receivedPDU struct {
	c   *Circuit
	src SNPA
	pdu []byte
}

// read is the Circuit's reader goroutine: it copies each PDU the
// Transport delivers and forwards it to the goroutine running Run until
// ctx ends, then returns nil. A read error wrapping ErrDropped records a
// frame the Transport discarded; any other read error is terminal for the
// Circuit, and read returns it naming the Circuit.
func (c *Circuit) read(ctx context.Context, pduC chan<- receivedPDU) error {
	buf := make([]byte, c.t.MaxPDULen())
	for {
		n, src, err := c.t.ReadPDU(buf)
		if err != nil {
			// Run closes the Transport only after ctx ends, so a read
			// error after that is the teardown's own.
			if ctx.Err() != nil {
				return nil
			}

			if errors.Is(err, ErrDropped) {
				if c.log.Enabled(ctx, slog.LevelDebug) {
					c.log.Debug("dropped frame", "err", err)
				}

				continue
			}

			return fmt.Errorf("isis: circuit %d transport read failed: %w", c.cfg.LocalCircuitID, err)
		}

		// A parsed PDU's TLV values alias these octets and the goroutine
		// running the Circuit holds them past the next read, so each PDU is
		// copied out of the reused buffer.
		p := receivedPDU{
			c:   c,
			src: src,
			pdu: bytes.Clone(buf[:n]),
		}

		select {
		case pduC <- p:
		case <-ctx.Done():
			return nil
		}
	}
}

// The core of a Circuit is step, nextDeadline, and shutdown, with step
// built from applyUsable, receive, and runDue. None of them starts a
// goroutine or waits on a read, so one goroutine can drive any number of
// Circuits through them: Run drives one, and Instance.Run drives many.

// step runs one wakeup of the Circuit at time now: the liveness reports
// SetUsable queued, then p if it came from this Circuit's reader, then
// whatever has come due.
func (c *Circuit) step(ctx context.Context, now time.Time, p receivedPDU) {
	// Liveness reports apply before the PDU, so each judges the adjacency
	// its caller saw rather than one the PDU has just brought Up.
	c.applyUsable(now)
	if p.c == c {
		c.receive(ctx, now, p)
	}

	c.runDue(ctx, now)
}

// applyUsable drains the reports SetUsable queued and applies each in
// order at time now: an unusable neighbor with which the Circuit holds an
// Up adjacency takes that adjacency Down, and every other report is a
// no-op.
func (c *Circuit) applyUsable(now time.Time) {
	c.usableMu.Lock()
	reports := c.usable
	c.usable = nil
	c.usableMu.Unlock()

	for _, r := range reports {
		if a := c.adj; !r.usable && a != nil && a.neighbor == r.neighbor && a.state == AdjacencyUp {
			c.down(now, DownNeighborUnusable)
		}
	}
}

// receive reports one PDU to the tap at time now, applies a point to
// point hello to the Circuit's adjacency, and hands an LSP or sequence
// numbers PDU to the flooding of the Instance running the Circuit. A
// hello which fails authentication, when the Circuit authenticates, is
// reported and dropped, as is every other PDU.
func (c *Circuit) receive(ctx context.Context, now time.Time, p receivedPDU) {
	hdr, err := ParseHeader(p.pdu)
	switch {
	case err != nil:
		if c.log.Enabled(ctx, slog.LevelDebug) {
			c.log.Debug("dropped PDU", "src", p.src, "err", err)
		}
	case c.cfg.Auth != nil && hdr.Type.isHello():
		// The circuit password covers every hello type, so it comes before
		// the dispatch on one, and the tap reports a hello which fails it.
		if err = c.cfg.Auth.verify(p.pdu); err != nil {
			c.authFailed(ctx, p.src, err)
		} else {
			c.authPassed(p.src)
		}
	}

	c.tap(PDUEvent{
		Direction: DirectionReceived,
		SNPA:      p.src,
		Header:    hdr,
		Raw:       p.pdu,
		Err:       err,
	})

	if err != nil {
		return
	}

	switch hdr.Type {
	case PDUPointToPointHello:
		c.receiveHello(ctx, now, p)
	case PDUL1LinkState, PDUL2LinkState:
		c.receiveLSP(ctx, now, hdr.Type.level(), p)
	case PDUL1CompleteSequence, PDUL2CompleteSequence, PDUL1PartialSequence, PDUL2PartialSequence:
		c.receiveSNP(ctx, now, hdr.Type, p)
	}
}

// authFailed records a received hello from src which failed
// authentication with err. The first failure of a run logs at Warn, since it is almost
// always a misconfiguration an operator must fix, and the rest at Debug.
func (c *Circuit) authFailed(ctx context.Context, src SNPA, err error) {
	if !c.authFailing {
		c.authFailing = true
		c.log.Warn("PDU authentication failing", "src", src, "err", err)
		return
	}

	if c.log.Enabled(ctx, slog.LevelDebug) {
		c.log.Debug("dropped PDU: authentication failed", "src", src, "err", err)
	}
}

// authPassed records a received hello from src which verified, logging
// the end of a run of failures.
func (c *Circuit) authPassed(src SNPA) {
	if c.authFailing {
		c.authFailing = false
		c.log.Info("PDU authentication recovered", "src", src)
	}
}

// receiveHello applies one received point to point hello to the Circuit's
// adjacency at time now. A hello which does not parse or fails a check is
// dropped and counted against the adjacency's holding time, never a
// reason to tear a Circuit down.
func (c *Circuit) receiveHello(ctx context.Context, now time.Time, p receivedPDU) {
	h, err := ParsePointToPointHello(p.pdu)
	if err != nil {
		if c.log.Enabled(ctx, slog.LevelDebug) {
			c.log.Debug("dropped hello", "src", p.src, "err", err)
		}

		return
	}

	// Outgoing multicast is delivered back to a packet socket. The
	// Transport's filter drops it in the kernel and this is the second
	// line, which ISO 10589 requires of LAN hello processing anyway.
	if p.src == c.t.LocalSNPA() || h.SourceID == c.cfg.SystemID {
		if c.log.Enabled(ctx, slog.LevelDebug) {
			c.log.Debug("dropped hello from this system", "src", p.src)
		}

		return
	}

	var (
		areas     []AreaAddress
		protocols []NLPID
		v4, v6    []netip.Addr
		threeWay  ThreeWayAdjacency
		haveTW    bool
	)

	for _, tlv := range h.TLVs {
		var err error
		switch tlv.Type {
		case TLVAreaAddresses:
			areas, err = tlv.AreaAddresses()
		case TLVProtocolsSupported:
			protocols, err = tlv.ProtocolsSupported()
		case TLVIPv4InterfaceAddresses:
			v4, err = tlv.IPv4InterfaceAddresses()
		case TLVIPv6InterfaceAddresses:
			v6, err = tlv.IPv6InterfaceAddresses()
		case TLVThreeWayAdjacency:
			threeWay, err = tlv.ThreeWayAdjacency()
			haveTW = true
		}

		if err != nil {
			if c.log.Enabled(ctx, slog.LevelDebug) {
				c.log.Debug("dropped hello", "src", p.src, "neighbor", h.SourceID, "err", err)
			}

			return
		}
	}

	// RFC 3719 section 9: a hello whose source differs from the
	// adjacency's neighbor deletes that adjacency. The system ID names a
	// point to point neighbor, not its link layer address.
	if a := c.adj; a != nil && a.neighbor != h.SourceID {
		c.down(now, DownNeighborSystemIDChanged)
	}

	// ISO 10589 clause 8.2.4.2: with an area address in common the
	// adjacency is valid for every level the two systems share; with none
	// it is valid only between two Level 2 systems, and is Level 2 only.
	levels := c.cfg.Levels & h.Levels
	if !sharesArea(c.cfg.AreaAddresses, areas) {
		levels &= Level2Only
	}

	if levels == 0 {
		if c.log.Enabled(ctx, slog.LevelDebug) {
			c.log.Debug("dropped hello: no level in common", "src", p.src, "neighbor", h.SourceID, "levels", h.Levels)
		}

		c.down(now, DownNoLevelInCommon)
		return
	}

	rx := c.receivedThreeWayState(threeWay)

	// A neighbor which sends no three way adjacency TLV gets ISO 10589's
	// assumption that the link works in both directions, which is what
	// FRR does with the handshake disabled.
	next := ThreeWayUp
	if haveTW {
		local := ThreeWayDown
		if c.adj != nil {
			local = c.adj.threeWay
		}

		next = nextThreeWay(local, rx)
	}

	if next == ThreeWayDown {
		// The neighbor claims an adjacency this system does not hold, and
		// this system holds none: a held adjacency is never three way
		// Down. Advertising Down is what drives the neighbor back through
		// Initializing.
		if c.log.Enabled(ctx, slog.LevelDebug) {
			c.log.Debug("neighbor claims an adjacency this system does not hold", "src", p.src, "neighbor", h.SourceID)
		}

		return
	}

	a := c.adj
	if a == nil {
		a = &adjacency{
			neighbor: h.SourceID,
			levels:   levels,
			threeWay: ThreeWayDown,
		}

		c.adj = a
	}

	// The neighbor's link layer address may change under it, such as on
	// a replaced interface, without disturbing the adjacency.
	a.snpa = p.src

	// A change in levels alone is not a state change, so the next event
	// carries it and none fires for it.
	a.levels = levels
	a.areas, a.protocols, a.v4, a.v6 = areas, protocols, v4, v6
	a.remoteCircuitID = threeWay.ExtendedLocalCircuitID
	a.expires = now.Add(h.HoldingTime)

	state := AdjacencyInitializing
	if next == ThreeWayUp {
		state = AdjacencyUp
	}

	// The neighbor cannot complete its own handshake until it sees this
	// system's new state, so a change is worth a hello now rather than at
	// the next interval.
	if a.threeWay != next {
		a.threeWay = next
		c.helloAt = now
	}

	if a.state != state {
		// What the Circuit owes a neighbor it no longer holds Up is owed
		// to nobody.
		if a.state == AdjacencyUp {
			c.clearFlooding()
		}

		a.state = state
		c.adjacencyEvent(a, 0)
	}
}

// receiveLSP hands one received LSP of level, at time now, to the
// flooding of the Instance running the Circuit. It drops the LSP unless
// the Circuit holds an Up adjacency at level, since a neighbor's hellos
// are what admit its LSPs, and drops one which does not parse, including
// one whose checksum does not verify. It drops an LSP whose LSP ID
// carries this system's own system ID too: ISO 10589 clause 7.3.15.1 c
// and d answer one by originating, which this system does not do. A
// Circuit running alone drops every LSP unread.
func (c *Circuit) receiveLSP(ctx context.Context, now time.Time, level Level, p receivedPDU) {
	if c.flood == nil {
		return
	}

	if !c.upAt(level) {
		if c.log.Enabled(ctx, slog.LevelDebug) {
			c.log.Debug("dropped LSP: no adjacency Up at its level", "src", p.src, "level", level)
		}

		return
	}

	l, err := ParseLSP(p.pdu)
	if err != nil {
		if c.log.Enabled(ctx, slog.LevelDebug) {
			c.log.Debug("dropped LSP", "src", p.src, "err", err)
		}

		return
	}

	if l.ID.SystemID == c.cfg.SystemID {
		if c.log.Enabled(ctx, slog.LevelDebug) {
			c.log.Debug("dropped LSP carrying this system's ID", "src", p.src, "lsp", l.ID.String(), "seq", l.SequenceNumber)
		}

		return
	}

	if err := c.flood.receiveLSP(now, c, l, p.pdu); err != nil {
		if c.log.Enabled(ctx, slog.LevelDebug) {
			c.log.Debug("dropped LSP", "src", p.src, "err", err)
		}
	}
}

// receiveSNP hands the LSP entries of one received sequence numbers PDU
// of type typ, at time now, to the flooding of the Instance running the
// Circuit. It drops the PDU unless the Circuit holds an Up adjacency at
// its level, unless its source is that adjacency's neighbor, and when it
// does not parse, its LSP entries TLVs included. A Circuit running alone
// drops every sequence numbers PDU unread.
func (c *Circuit) receiveSNP(ctx context.Context, now time.Time, typ PDUType, p receivedPDU) {
	if c.flood == nil {
		return
	}

	level := typ.level()
	if !c.upAt(level) {
		if c.log.Enabled(ctx, slog.LevelDebug) {
			c.log.Debug("dropped sequence numbers PDU: no adjacency Up at its level", "src", p.src, "type", typ)
		}

		return
	}

	var (
		source SystemID
		tlvs   []TLV
		err    error
	)

	switch typ {
	case PDUL1CompleteSequence, PDUL2CompleteSequence:
		var s *CSNP
		if s, err = ParseCSNP(p.pdu); err == nil {
			source, tlvs = s.SourceID, s.TLVs
		}
	default:
		var s *PSNP
		if s, err = ParsePSNP(p.pdu); err == nil {
			source, tlvs = s.SourceID, s.TLVs
		}
	}

	if err != nil {
		if c.log.Enabled(ctx, slog.LevelDebug) {
			c.log.Debug("dropped sequence numbers PDU", "src", p.src, "type", typ, "err", err)
		}

		return
	}

	if source != c.adj.neighbor {
		if c.log.Enabled(ctx, slog.LevelDebug) {
			c.log.Debug("dropped sequence numbers PDU from another system", "src", p.src, "type", typ, "source", source.String())
		}

		return
	}

	// Every TLV is parsed before any entry is acted on, so a PDU which
	// fails to parse changes nothing.
	var es []LSPEntry
	for _, tlv := range tlvs {
		if tlv.Type != TLVLSPEntries {
			continue
		}

		tes, err := tlv.LSPEntries()
		if err != nil {
			if c.log.Enabled(ctx, slog.LevelDebug) {
				c.log.Debug("dropped sequence numbers PDU", "src", p.src, "type", typ, "err", err)
			}

			return
		}

		es = append(es, tes...)
	}

	c.flood.receiveEntries(now, c, level, es)
}

// upAt reports whether the Circuit holds an Up adjacency usable at level.
func (c *Circuit) upAt(level Level) bool {
	a := c.adj
	return a != nil && a.state == AdjacencyUp && a.levels.Has(level)
}

// queuePSNP records e at time now for the next PSNP of level, in place
// of any entry for the same LSP, and arms the PSNP timer when nothing was
// pending. The flooding of the Instance running the Circuit calls it.
func (c *Circuit) queuePSNP(now time.Time, level Level, e LSPEntry) {
	k := levelIndex(level)
	if c.psnp[k] == nil {
		c.psnp[k] = make(map[LSPID]LSPEntry)
	}

	c.psnp[k][e.ID] = e
	if c.psnpAt.IsZero() {
		c.psnpAt = now.Add(jittered(partialSNPInterval))
	}
}

// clearFlooding forgets every entry pending for the next PSNPs and
// disarms their timer, once the adjacency they were for has left Up.
func (c *Circuit) clearFlooding() {
	for _, set := range c.psnp {
		clear(set)
	}

	c.psnpAt = time.Time{}
}

// sendPSNPs sends every pending entry, each level's in its own PSNPs,
// and empties the sets. Entries for a level the adjacency is no longer
// Up at are dropped unsent.
func (c *Circuit) sendPSNPs(ctx context.Context) {
	c.psnpAt = time.Time{}
	for _, level := range []Level{Level1, Level2} {
		set := c.psnp[levelIndex(level)]
		if len(set) == 0 {
			continue
		}

		// The order on the wire is ascending LSPID, so what a neighbor
		// receives does not depend on how a map iterates.
		es := slices.SortedFunc(maps.Values(set), func(a, b LSPEntry) int { return a.ID.Compare(b.ID) })
		clear(set)

		if c.upAt(level) {
			c.sendPSNP(ctx, level, es)
		}
	}
}

// sendPSNP sends es as PSNPs of level, in order, each holding as many
// LSP entries TLVs of up to 15 entries as fit the link's PDU size.
func (c *Circuit) sendPSNP(ctx context.Context, level Level, es []LSPEntry) {
	typ := PDUL1PartialSequence
	if level == Level2 {
		typ = PDUL2PartialSequence
	}

	for len(es) > 0 {
		var tlvs []TLV
		space := c.t.MaxPDULen() - typ.fixedHeaderLen()
		for len(es) > 0 && space >= 2+lspEntryLen {
			n := min(len(es), maxLSPEntries, (space-2)/lspEntryLen)
			tlv, err := LSPEntriesTLV(es[:n])
			if err != nil {
				c.log.Error("failed to build PSNP", "err", err)
				return
			}

			tlvs = append(tlvs, tlv)
			es = es[n:]
			space -= 2 + n*lspEntryLen
		}

		// NewCircuit proved a hello fits the link, and a PSNP of one entry
		// is shorter than any hello, so this guards only the loop.
		if len(tlvs) == 0 {
			c.log.Error("link is too small for a PSNP", "max_pdu_len", c.t.MaxPDULen())
			return
		}

		psnp := &PSNP{
			Level:    level,
			SourceID: c.cfg.SystemID,
			TLVs:     tlvs,
		}

		b, err := psnp.AppendBinary(c.wb[:0])
		if err != nil {
			c.log.Error("failed to build PSNP", "err", err)
			return
		}

		c.wb = b
		c.write(ctx, typ, b)
	}
}

// runDue expires the adjacency if its holding time has run out at time
// now, then sends the pending PSNPs and the hello if each has come due.
func (c *Circuit) runDue(ctx context.Context, now time.Time) {
	if a := c.adj; a != nil && !now.Before(a.expires) {
		c.down(now, DownHoldingTimeExpired)
	}

	if !c.psnpAt.IsZero() && !now.Before(c.psnpAt) {
		c.sendPSNPs(ctx)
	}

	if !now.Before(c.helloAt) {
		c.transmit(ctx, now)
	}
}

// nextDeadline is when the Circuit next has work to do: the next hello,
// the adjacency's holding timer, or the pending PSNPs, whichever comes
// first.
func (c *Circuit) nextDeadline() time.Time {
	next := c.helloAt
	if a := c.adj; a != nil && a.expires.Before(next) {
		next = a.expires
	}

	if !c.psnpAt.IsZero() && c.psnpAt.Before(next) {
		next = c.psnpAt
	}

	return next
}

// shutdown takes the adjacency down at time now and closes the Transport.
// With farewell set it first sends one last hello, which advertises the
// three way state Down now that no adjacency remains.
func (c *Circuit) shutdown(ctx context.Context, now time.Time, farewell bool) {
	c.down(now, DownCircuitStopped)

	if farewell {
		c.transmit(ctx, now)
	}

	if err := c.t.Close(); err != nil {
		c.log.Debug("failed to close transport", "err", err)
	}
}

// down deletes the adjacency at time now and reports it Down for reason.
// The Circuit then advertises Down, and its next hello is due at once so
// the neighbor stops routing through the link as soon as it can. down is
// a no-op when the Circuit holds no adjacency or holds one already Down.
func (c *Circuit) down(now time.Time, reason DownReason) {
	a := c.adj
	if a == nil {
		return
	}

	c.adj = nil
	c.clearFlooding()
	if a.state == AdjacencyDown {
		return
	}

	a.state = AdjacencyDown
	c.helloAt = now
	c.adjacencyEvent(a, reason)
}

// adjacencyEvent logs one adjacency state change and reports it to the
// caller.
func (c *Circuit) adjacencyEvent(a *adjacency, reason DownReason) {
	c.log.Info(
		"adjacency state change",
		"neighbor", a.neighbor.String(),
		"snpa", a.snpa.String(),
		"state", a.state,
		"levels", a.levels,
		"reason", reason,
	)

	if h := c.cfg.OnAdjacency; h != nil {
		h(c, a.event(reason))
	}
}

// transmit sends one hello and schedules the next. Write failures are
// reported and dropped: a lost hello costs a hello interval, and a dead
// Transport surfaces through the reader.
func (c *Circuit) transmit(ctx context.Context, now time.Time) {
	c.helloAt = now.Add(jittered(c.cfg.HelloInterval))

	b, err := c.appendPointToPointHello(c.wb[:0], c.threeWayAdjacency())
	if err != nil {
		c.log.Error("failed to build hello", "err", err)
		return
	}

	c.wb = b
	c.write(ctx, PDUPointToPointHello, b)
}

// write sends b, one PDU of type typ, to the neighbor and reports it to
// the tap. A write failure is reported and dropped, since every PDU a
// Circuit sends is sent again or made moot by a later one, and a dead
// Transport surfaces through the reader.
func (c *Circuit) write(ctx context.Context, typ PDUType, b []byte) {
	// RFC 5309 section 4.1 recommends AllISs for a point to point Circuit
	// over a LAN.
	dst := AllISs()
	err := c.t.WritePDU(dst, b)
	c.tap(PDUEvent{
		Direction: DirectionSent,
		SNPA:      dst,
		Header: Header{
			Type:            typ,
			LengthIndicator: uint8(typ.fixedHeaderLen()),
		},
		Raw: b,
		Err: err,
	})

	if err != nil && c.log.Enabled(ctx, slog.LevelDebug) {
		c.log.Debug("failed to write PDU", "type", typ, "err", err)
	}
}

// appendPointToPointHello encodes the Circuit's hello onto b, with tw as
// the three way adjacency TLV in its last slot, padded to the link's PDU
// size when the padding mode calls for it, and signed when the Circuit
// authenticates.
func (c *Circuit) appendPointToPointHello(b []byte, tw ThreeWayAdjacency) ([]byte, error) {
	threeWay, err := ThreeWayAdjacencyTLV(tw)
	if err != nil {
		return nil, err
	}

	c.hello.TLVs[len(c.hello.TLVs)-1] = threeWay

	c.hello.PadTo = 0
	if c.padding() {
		c.hello.PadTo = c.t.MaxPDULen()
	}

	start := len(b)
	b, err = c.hello.AppendBinary(b)
	if err != nil {
		return nil, err
	}

	// RFC 5304 section 2 signs a hello after it is padded.
	if c.cfg.Auth != nil {
		if err := c.cfg.Auth.sign(b[start:]); err != nil {
			return nil, err
		}
	}

	return b, nil
}

// threeWayAdjacency is the three way adjacency TLV's value for the next
// hello: this system's own view of the adjacency, and what it has heard
// of the neighbor. A Circuit holding no adjacency advertises Down with its
// own extended local circuit ID and names no neighbor.
func (c *Circuit) threeWayAdjacency() ThreeWayAdjacency {
	t := ThreeWayAdjacency{
		State:                  ThreeWayDown,
		ExtendedLocalCircuitID: c.cfg.ExtendedLocalCircuitID,
	}

	if a := c.adj; a != nil {
		t.State = a.threeWay
		t.NeighborSystemID = a.neighbor
		t.NeighborExtendedLocalCircuitID = a.remoteCircuitID
	}

	return t
}

// receivedThreeWayState is the three way state a hello's TLV tw counts
// as. RFC 5303 section 3.2: a TLV which names a neighbor other than this
// system, by system ID or extended local circuit ID, is not evidence that
// this system has been heard, so it counts as Down.
func (c *Circuit) receivedThreeWayState(tw ThreeWayAdjacency) ThreeWayState {
	switch {
	case tw.NeighborSystemID == (SystemID{}):
		// The neighbor has heard no one yet, so its state stands.
		return tw.State
	case tw.NeighborSystemID != c.cfg.SystemID,
		tw.NeighborExtendedLocalCircuitID != c.cfg.ExtendedLocalCircuitID:
		return ThreeWayDown
	default:
		return tw.State
	}
}

// padding reports whether the next hello is padded to the link's PDU
// size. ISO 10589 clause 8.2.3 pads every hello, so an adjacency forms
// only over a link which carries a full sized PDU: PadAlways does that.
// PadDuringAdjacencyFormation pads only while the adjacency is not Up,
// and PadNever never pads.
func (c *Circuit) padding() bool {
	switch c.cfg.Padding {
	case PadAlways:
		return true
	case PadDuringAdjacencyFormation:
		// The adjacency is read on every hello, so one which falls from Up
		// or is deleted pads the next hello again with nothing to reset.
		return c.adj == nil || c.adj.state != AdjacencyUp
	default:
		return false
	}
}

// holdingTime is what this Circuit's hellos advertise: the hello interval
// times the multiplier, rounded up to the whole seconds the wire carries
// and clamped to its 16 bits, as FRR clamps its own.
func (c *Circuit) holdingTime() time.Duration {
	d := time.Duration(c.cfg.HoldingMultiplier) * c.cfg.HelloInterval
	s := (d + time.Second - 1) / time.Second
	return time.Duration(min(max(s, 1), math.MaxUint16)) * time.Second
}

// tap reports one PDU crossing the Circuit to the caller.
func (c *Circuit) tap(e PDUEvent) {
	if h := c.cfg.OnPDU; h != nil {
		h(c, e)
	}
}

// jittered scales d by a random factor in [0.75, 1.0), the jitter ISO
// 10589 clause 10.1 applies to every periodic timer so systems do not
// synchronize.
func jittered(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.75 + 0.25*rand.Float64()))
}
