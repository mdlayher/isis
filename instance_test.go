package isis_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"

	"github.com/mdlayher/isis"
)

func TestNewInstanceErrors(t *testing.T) {
	t.Parallel()

	base := isis.InstanceConfig{
		SystemID:      endA.sys,
		AreaAddresses: []isis.AreaAddress{mustAreaAddress(t, []byte{0x49, 0x00, 0x01})},
		Levels:        isis.Level2Only,
	}

	// Each case changes one field of a valid configuration, so the error
	// it pins proves the configuration reached the check it names.
	tests := []struct {
		name string
		edit func(c *isis.InstanceConfig)
		err  string
	}{
		{
			name: "zero system ID",
			edit: func(c *isis.InstanceConfig) { c.SystemID = isis.SystemID{} },
			err:  "isis: system ID must be nonzero",
		},
		{
			name: "no area addresses",
			edit: func(c *isis.InstanceConfig) { c.AreaAddresses = nil },
			err:  "isis: at least one area address is required",
		},
		{
			name: "no levels",
			edit: func(c *isis.InstanceConfig) { c.Levels = 0 },
			err:  "isis: instance levels are required",
		},
		{
			name: "a level set which does not exist",
			edit: func(c *isis.InstanceConfig) { c.Levels = 4 },
			err:  "isis: level set 4 does not exist",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			cfg := base
			tt.edit(&cfg)

			i, err := isis.NewInstance(cfg)
			if err == nil {
				t.Fatalf("expected an error, but built %+v", i)
			}

			if err.Error() != tt.err {
				t.Fatalf("unexpected error: want %q, got %q", tt.err, err)
			}
		})
	}
}

func TestInstanceAddCircuitErrors(t *testing.T) {
	t.Parallel()

	area := mustAreaAddress(t, []byte{0x49, 0x00, 0x01})

	// addFirst adds a valid Circuit over tr, which a case's own Circuit
	// then collides with.
	addFirst := func(t *testing.T, i *isis.Instance, tr *memTransport) {
		t.Helper()

		if _, err := i.AddCircuit(tr, managedConfig(t, endA)); err != nil {
			t.Fatalf("failed to add first circuit: %v", err)
		}
	}

	// Each case's Circuit is endA's over a fresh Transport, after setup has
	// run against the Instance and that Transport.
	tests := []struct {
		name  string
		setup func(t *testing.T, i *isis.Instance, tr *memTransport)
		edit  func(c *isis.CircuitConfig)
		err   string
	}{
		{
			name: "a system ID",
			edit: func(c *isis.CircuitConfig) { c.SystemID = endA.sys },
			err:  "isis: a circuit added to an instance takes the instance's identity",
		},
		{
			name: "area addresses",
			edit: func(c *isis.CircuitConfig) { c.AreaAddresses = []isis.AreaAddress{area} },
			err:  "isis: a circuit added to an instance takes the instance's identity",
		},
		{
			name: "levels outside the instance's",
			edit: func(c *isis.CircuitConfig) { c.Levels = isis.Level1And2 },
			err:  "isis: circuit levels Level 1 and 2 are not within instance levels Level 2 only",
		},
		{
			name: "a check NewCircuit makes",
			edit: func(c *isis.CircuitConfig) { c.Type = 0 },
			err:  "isis: circuit type is required",
		},
		{
			name: "a duplicate local circuit ID",
			setup: func(t *testing.T, i *isis.Instance, _ *memTransport) {
				addFirst(t, i, &memTransport{maxPDU: linkPDULength})
			},
			edit: func(c *isis.CircuitConfig) { c.ExtendedLocalCircuitID = 0x1a },
			err:  "isis: local circuit ID 10 is already in use on this instance",
		},
		{
			name: "a duplicate extended local circuit ID",
			setup: func(t *testing.T, i *isis.Instance, _ *memTransport) {
				addFirst(t, i, &memTransport{maxPDU: linkPDULength})
			},
			edit: func(c *isis.CircuitConfig) { c.LocalCircuitID = 0x1a },
			err:  "isis: extended local circuit ID 10 is already in use on this instance",
		},
		{
			name:  "the same transport twice",
			setup: addFirst,
			edit: func(c *isis.CircuitConfig) {
				c.LocalCircuitID = 0x1a
				c.ExtendedLocalCircuitID = 0x1a
			},
			err: "isis: transport is already in use by circuit 10 on this instance",
		},
		{
			// An Instance with no Circuits returns from Run at once on a
			// canceled context, which leaves it having run.
			name: "after run",
			setup: func(t *testing.T, i *isis.Instance, _ *memTransport) {
				ctx, cancel := context.WithCancel(t.Context())
				cancel()

				if err := i.Run(ctx); !errors.Is(err, context.Canceled) {
					t.Fatalf("unexpected run error: %v", err)
				}
			},
			err: "isis: circuits cannot be added to an instance which is running or has run",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			i := newInstance(t)
			tr := &memTransport{maxPDU: linkPDULength}
			if tt.setup != nil {
				tt.setup(t, i, tr)
			}

			cfg := managedConfig(t, endA)
			if tt.edit != nil {
				tt.edit(&cfg)
			}

			c, err := i.AddCircuit(tr, cfg)
			if err == nil {
				t.Fatalf("expected an error, but added %+v", c)
			}

			if err.Error() != tt.err {
				t.Fatalf("unexpected error: want %q, got %q", tt.err, err)
			}
		})
	}
}

// The Instance runs every Circuit it owns, so a Circuit's own Run refuses
// it as though it were already running.
func TestInstanceCircuitRunRefused(t *testing.T) {
	t.Parallel()

	c, err := newInstance(t).AddCircuit(&memTransport{maxPDU: linkPDULength}, managedConfig(t, endA))
	if err != nil {
		t.Fatalf("failed to add circuit: %v", err)
	}

	err = c.Run(t.Context())
	if err == nil {
		t.Fatal("expected an error from the circuit's own run")
	}

	if want := "isis: circuit is already running or has run"; err.Error() != want {
		t.Fatalf("unexpected run error: want %q, got %q", want, err)
	}
}

// One Instance runs two Circuits over two links from one goroutine. Each
// forms its adjacency and reports it with its own Circuit, both keep
// sending hellos past a holding time, and a liveness report on one
// Circuit takes only that Circuit's adjacency Down.
func TestInstanceRunsManyCircuits(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := newInstanceRig(t, endB, endC)
		defer r.stopFar(t)
		defer r.stop(t)

		for k, e := range []end{endB, endC} {
			ae := r.local[k].waitAdjacency(t, isis.AdjacencyUp)
			if ae.Circuit != r.local[k].c {
				t.Fatalf("circuit %d: adjacency reported by another circuit", k)
			}

			if ae.Event.Neighbor != e.sys {
				t.Fatalf("circuit %d: unexpected neighbor: want %q, got %q", k, e.sys, ae.Event.Neighbor)
			}

			r.far[k].waitAdjacency(t, isis.AdjacencyUp)
		}

		// More hellos than fit in a holding time, sent by each Circuit after
		// both adjacencies are Up, with no adjacency event anywhere, prove
		// both links stay up on the Instance's one goroutine.
		synctest.Wait()
		for _, n := range r.local {
			n.drainTap()
		}

		for _, n := range r.local {
			for range int(holdingTime/helloInterval) + 2 {
				n.sentPDU(t)
			}
		}

		synctest.Wait()
		for k := range r.local {
			r.local[k].wantNoAdjacency(t)
			r.far[k].wantNoAdjacency(t)
		}

		r.local[0].c.SetUsable(endB.sys, false)

		ae := r.local[0].wantAdjacency(t, isis.AdjacencyDown)
		if want := isis.DownNeighborUnusable; ae.Event.Reason != want {
			t.Fatalf("unexpected reason: want %q, got %q", want, ae.Event.Reason)
		}

		synctest.Wait()
		r.local[1].wantNoAdjacency(t)
		r.far[1].wantNoAdjacency(t)
	})
}

// A read failure on one Circuit's Transport ends the Instance with that
// Circuit's error. The failed link gets no farewell, so its far end waits
// out a holding time, while the other link's far end leaves Up at once.
// The bubble proves no goroutine outlives Run.
func TestInstanceTransportFailureEndsRun(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := newInstanceRig(t, endB, endC)
		defer r.stopFar(t)

		for k := range r.local {
			r.local[k].waitAdjacency(t, isis.AdjacencyUp)
			r.far[k].waitAdjacency(t, isis.AdjacencyUp)
		}

		// Once every Circuit is idle, what a far end receives from here on
		// follows the failure.
		synctest.Wait()
		for _, n := range r.far {
			n.drainTap()
		}

		want := errors.New("the interface went away")
		r.local[0].tr.failRead(want)

		err := r.wait(t)
		if !errors.Is(err, want) {
			t.Fatalf("unexpected run error: %v", err)
		}

		if want := "isis: circuit 10 transport read failed: the interface went away"; err.Error() != want {
			t.Fatalf("unexpected run error text: want %q, got %q", want, err)
		}

		for k, n := range r.local {
			ae := n.wantAdjacency(t, isis.AdjacencyDown)
			if want := isis.DownCircuitStopped; ae.Event.Reason != want {
				t.Fatalf("circuit %d: unexpected reason: want %q, got %q", k, want, ae.Event.Reason)
			}
		}

		synctest.Wait()
		if tes := received(r.far[0].tapped()); len(tes) != 0 {
			t.Fatalf("expected nothing on the failed link, but tapped %+v", tes)
		}

		wantFarewell(t, r.far[1], endA.id+1)
		r.far[1].wantAdjacency(t, isis.AdjacencyInitializing)

		for k, n := range r.far {
			ae := n.wantAdjacency(t, isis.AdjacencyDown)
			if want := isis.DownHoldingTimeExpired; ae.Event.Reason != want {
				t.Fatalf("far end %d: unexpected reason: want %q, got %q", k, want, ae.Event.Reason)
			}
		}
	})
}

// Canceling Run sends a farewell on every link, so every far end leaves
// Up at once, closes every Transport, and returns the cancellation.
func TestInstanceCancelFarewellsEveryCircuit(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := newInstanceRig(t, endB, endC)
		defer r.stopFar(t)

		for k := range r.local {
			r.local[k].waitAdjacency(t, isis.AdjacencyUp)
			r.far[k].waitAdjacency(t, isis.AdjacencyUp)
		}

		synctest.Wait()
		for _, n := range r.far {
			n.drainTap()
		}

		r.stop(t)
		synctest.Wait()

		for k, n := range r.far {
			wantFarewell(t, n, endA.id+uint32(k))
			n.wantAdjacency(t, isis.AdjacencyInitializing)

			if _, _, err := r.local[k].tr.ReadPDU(make([]byte, linkPDULength)); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("circuit %d: unexpected read error on a stopped Transport: %v", k, err)
			}
		}
	})
}

// An Instance with no Circuits runs until its context ends.
func TestInstanceRunIdleWithoutCircuits(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var r runner
		r.start(t, newInstance(t).Run)

		synctest.Wait()
		select {
		case err := <-r.runC:
			t.Fatalf("run returned before cancellation: %v", err)
		default:
		}

		r.stop(t)
	})
}

// Run may be called once.
func TestInstanceRunTwice(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		r := newInstanceRig(t, endB)
		defer r.stopFar(t)
		defer r.stop(t)

		// The rig's own Run must have taken the Instance before a second
		// call can be refused.
		synctest.Wait()

		err := r.i.Run(t.Context())
		if err == nil {
			t.Fatal("expected an error from a second run")
		}

		if want := "isis: instance is already running or has run"; err.Error() != want {
			t.Fatalf("unexpected second run error: want %q, got %q", want, err)
		}
	})
}

// wantFarewell requires that n received exactly one PDU since its tap was
// drained: a farewell hello advertising three way Down from the Circuit
// with extended local circuit ID id.
func wantFarewell(t *testing.T, n *node, id uint32) {
	t.Helper()

	tes := received(n.tapped())
	if len(tes) != 1 {
		t.Fatalf("expected one farewell hello, but tapped %+v", tes)
	}

	want := isis.ThreeWayAdjacency{
		State:                  isis.ThreeWayDown,
		ExtendedLocalCircuitID: id,
	}

	if d := diff(t, want, threeWayOf(t, tes[0].Event.Raw)); d != "" {
		t.Fatalf("unexpected farewell three way adjacency (-want +got):\n%s", d)
	}
}
