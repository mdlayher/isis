package isis

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"time"
)

// An InstanceConfig configures an Instance.
type InstanceConfig struct {
	// Identity names the system the Instance runs. Every Circuit it owns
	// takes it.
	Identity

	// Levels is the set of levels the Instance runs. It is required, and
	// every Circuit's levels fall within it.
	Levels LevelSet

	// Logger, if set, records the Instance's own events. A nil Logger
	// discards them. Each Circuit carries its own CircuitConfig.Logger.
	Logger *slog.Logger
}

// An Instance is one system running many Circuits from one goroutine, each
// sharing the Instance's Identity. NewInstance builds one, AddCircuit adds
// each Circuit, and Run runs them all.
//
// The Instance has one lifetime, so one Circuit's Transport failure ends
// it. A link going down is not such a failure: it reads as ErrDropped, and
// the adjacency expires on its holding time. Circuits which must fail
// independently run on their own.
type Instance struct {
	cfg InstanceConfig
	log *slog.Logger

	// usableC wakes Run on a SetUsable report from any of the Instance's
	// Circuits, which all share it.
	usableC chan struct{}

	// mu guards started and circuits. circuits is fixed once started is
	// set, so Run reads it without the lock from then on.
	mu       sync.Mutex
	started  bool
	circuits []*Circuit
}

// NewInstance validates the configuration and produces an Instance with no
// Circuits. Nothing runs until Run.
func NewInstance(c InstanceConfig) (*Instance, error) {
	if err := c.Identity.validate(); err != nil {
		return nil, err
	}

	if c.Levels == 0 {
		return nil, errors.New("isis: instance levels are required")
	}

	if c.Levels > Level1And2 {
		return nil, fmt.Errorf("isis: level set %d does not exist", uint8(c.Levels))
	}

	// Configuration is immutable once built, so the slice is the
	// Instance's own rather than the caller's.
	c.AreaAddresses = slices.Clone(c.AreaAddresses)

	log := c.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	return &Instance{
		cfg:     c,
		log:     log.With("system_id", c.SystemID.String()),
		usableC: make(chan struct{}, 1),
	}, nil
}

// AddCircuit builds a Circuit over t from c, as NewCircuit does, and adds
// it to the Instance, which runs it from then on. c leaves its Identity
// unset, since the Circuit takes the Instance's, and its levels fall
// within the Instance's. Its LocalCircuitID, its ExtendedLocalCircuitID,
// and t are each unique among the Instance's Circuits. A zero
// ExtendedLocalCircuitID is chosen at random from the values still unused,
// so only a value the caller chose can collide. t is compared by identity
// with the other Circuits' Transports, so it must be of a comparable type,
// as every pointer is.
//
// AddCircuit is called before Run only. The Circuit it returns serves
// SetUsable and identifies the Circuit to hooks, and its own Run returns
// an error, because the Instance runs it. Ownership of t passes to the
// Instance when Run is called: a caller which never reaches Run closes t
// itself.
func (i *Instance) AddCircuit(t Transport, c CircuitConfig) (*Circuit, error) {
	i.mu.Lock()
	defer i.mu.Unlock()

	if i.started {
		return nil, errors.New("isis: circuits cannot be added to an instance which is running or has run")
	}

	if c.SystemID != (SystemID{}) || len(c.AreaAddresses) > 0 {
		return nil, errors.New("isis: a circuit added to an instance takes the instance's identity")
	}

	c.Identity = i.cfg.Identity

	if c.Levels&^i.cfg.Levels != 0 {
		return nil, fmt.Errorf("isis: circuit levels %s are not within instance levels %s", c.Levels, i.cfg.Levels)
	}

	// newCircuit would choose a zero ExtendedLocalCircuitID too, but only
	// the Instance knows which values its other Circuits already hold.
	if c.ExtendedLocalCircuitID == 0 {
		for c.ExtendedLocalCircuitID == 0 || slices.ContainsFunc(i.circuits, func(o *Circuit) bool {
			return o.cfg.ExtendedLocalCircuitID == c.ExtendedLocalCircuitID
		}) {
			c.ExtendedLocalCircuitID = rand.Uint32()
		}
	}

	circuit, err := newCircuit(t, c, i.usableC)
	if err != nil {
		return nil, err
	}

	for _, o := range i.circuits {
		switch {
		case o.cfg.LocalCircuitID == circuit.cfg.LocalCircuitID:
			return nil, fmt.Errorf("isis: local circuit ID %d is already in use on this instance", o.cfg.LocalCircuitID)
		case o.cfg.ExtendedLocalCircuitID == circuit.cfg.ExtendedLocalCircuitID:
			return nil, fmt.Errorf("isis: extended local circuit ID %d is already in use on this instance", o.cfg.ExtendedLocalCircuitID)
		case o.t == t:
			return nil, fmt.Errorf("isis: transport is already in use by circuit %d on this instance", o.cfg.LocalCircuitID)
		}
	}

	// The Instance runs the Circuit, so the Circuit's own Run refuses it as
	// though it were already running.
	circuit.started.Store(true)
	i.circuits = append(i.circuits, circuit)

	return circuit, nil
}

// A readError is a reader's failure, the cause it cancels the Instance's
// readers with: its Circuit and the error read returned.
type readError struct {
	c   *Circuit
	err error
}

func (e *readError) Error() string { return e.err.Error() }

// Run runs every Circuit of the Instance until ctx is canceled or one
// Circuit's Transport fails, as Circuit.Run runs one, on the goroutine
// calling Run and one reader goroutine per Circuit.
//
// Cancellation takes every Circuit down with its farewell hello. A
// Transport failure ends the Instance: the failed Circuit shuts down
// without a farewell, since its Transport is gone, and every other Circuit
// shuts down with one. Every exit closes every Transport and waits for
// every reader goroutine. Nothing retries.
//
// Run always returns a non-nil error:
//
//   - ctx's error, once canceled. A non-nil ctx.Err() marks a clean
//     shutdown even when a Transport failure raced it. An Instance with no
//     Circuits waits for this alone.
//   - The failed Circuit's Transport read error, wrapped with its circuit
//     ID.
//   - An error when Run was already called, which touches nothing.
func (i *Instance) Run(ctx context.Context) error {
	i.mu.Lock()
	started := i.started
	i.started = true
	i.mu.Unlock()

	if started {
		return errors.New("isis: instance is already running or has run")
	}

	i.log.Info("instance running", "levels", i.cfg.Levels, "circuits", len(i.circuits))

	if len(i.circuits) == 0 {
		<-ctx.Done()
		return ctx.Err()
	}

	// The readers' context ends when the caller cancels or a reader fails,
	// and only the first failure becomes its cause. Run returns only after
	// stop has joined every reader.
	rctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	pduC := make(chan receivedPDU)
	var wg sync.WaitGroup
	for _, c := range i.circuits {
		wg.Go(func() {
			if err := c.read(rctx, pduC); err != nil {
				cancel(&readError{
					c:   c,
					err: err,
				})
			}
		})
	}

	now := time.Now()
	for _, c := range i.circuits {
		c.log.Info("circuit running", "levels", c.cfg.Levels)
		c.transmit(ctx, now)
	}

	t := time.NewTimer(i.nextDeadline().Sub(now))
	defer t.Stop()

	for {
		// p names the Circuit whose reader it came from, and stays the
		// zero value, which names none, unless a PDU woke the loop.
		var p receivedPDU

		select {
		case <-rctx.Done():
			return i.stop(ctx, rctx, &wg)
		case <-t.C:
			// Next tick.
		case <-i.usableC:
			// A liveness report for some Circuit, which its step drains.
		case p = <-pduC:
		}

		// See Circuit.Run: one clock read per wakeup, and every Circuit
		// runs whatever has come due before the Instance sleeps again.
		now = time.Now()
		for _, c := range i.circuits {
			c.step(ctx, now, p)
		}

		t.Reset(i.nextDeadline().Sub(now))
	}
}

// stop shuts every Circuit down once the readers' context rctx has ended
// and joins the readers. A cancellation of ctx wins a race with a reader
// failure, as in Circuit.Run, and sends every Circuit's farewell.
// Otherwise the failed Circuit, whose Transport has nowhere to send one,
// shuts down without it, and stop returns its error.
func (i *Instance) stop(ctx, rctx context.Context, wg *sync.WaitGroup) error {
	now := time.Now()

	var failed *Circuit
	err := ctx.Err()
	if err == nil {
		// Only a reader's failure ends rctx while ctx lives. Any other
		// cause names no failed Circuit, so every Circuit sends its
		// farewell and Run returns that cause.
		err = context.Cause(rctx)
		if re, ok := errors.AsType[*readError](err); ok {
			failed, err = re.c, re.err
			i.log.Error("circuit transport failed, stopping instance", "circuit", failed.cfg.LocalCircuitID, "err", err)
		}
	}

	for _, c := range i.circuits {
		c.shutdown(ctx, now, c != failed)
	}

	wg.Wait()
	return err
}

// nextDeadline is when the Instance next has work to do: the earliest
// deadline among its Circuits.
func (i *Instance) nextDeadline() time.Time {
	next := i.circuits[0].nextDeadline()
	for _, c := range i.circuits[1:] {
		if d := c.nextDeadline(); d.Before(next) {
			next = d
		}
	}

	return next
}
