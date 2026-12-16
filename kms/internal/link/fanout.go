package link

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"meshtastic_qkd/internal/agentproto"
)

// Fanout drives several radios on one Pi as one, for the bench role: each key goes into all of them at the same moment, they park
// together, the first one sends, and whatever any of them hears reaches the node
type Fanout struct {
	radios []Radio
	rx     chan agentproto.Event
}

func NewFanout(radios ...Radio) *Fanout {
	f := &Fanout{radios: radios, rx: make(chan agentproto.Event, 64)}
	for _, r := range radios {
		go func(in <-chan agentproto.Event) {
			for ev := range in {
				select {
				case f.rx <- ev:
				default: // a full queue drops the packet, as a radio would
				}
			}
		}(r.Rx())
	}
	return f
}

// each runs fn on every radio at once and joins the errors, naming the radio
func (f *Fanout) each(fn func(i int, r Radio) error) error {
	errs := make([]error, len(f.radios))
	var wg sync.WaitGroup
	for i, r := range f.radios {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = fn(i, r) }()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			errs[i] = fmt.Errorf("radio %d: %w", i+1, err)
		}
	}
	return errors.Join(errs...)
}

func (f *Fanout) Prepare(ctx context.Context, key []byte, keyID string, epoch uint64) error {
	return f.each(func(_ int, r Radio) error { return r.Prepare(ctx, key, keyID, epoch) })
}

// Fire writes the staged key into every radio at the same moment; the check value is the first radio's, all of them hold the same key
func (f *Fanout) Fire(ctx context.Context) (string, error) {
	fps := make([]string, len(f.radios))
	err := f.each(func(i int, r Radio) error {
		fp, err := r.Fire(ctx)
		fps[i] = fp
		return err
	})
	return fps[0], err
}

func (f *Fanout) Abort(ctx context.Context) {
	f.each(func(_ int, r Radio) error { r.Abort(ctx); return nil })
}

func (f *Fanout) Apply(ctx context.Context, key []byte, keyID string) error {
	return f.each(func(_ int, r Radio) error { return r.Apply(ctx, key, keyID) })
}

func (f *Fanout) Park(ctx context.Context) error {
	return f.each(func(_ int, r Radio) error { return r.Park(ctx) })
}

func (f *Fanout) SetControl(ctx context.Context, key []byte) error {
	return f.each(func(_ int, r Radio) error { return r.SetControl(ctx, key) })
}

func (f *Fanout) Send(ctx context.Context, slot string, port uint32, payload []byte) error {
	return f.radios[0].Send(ctx, slot, port, payload)
}

func (f *Fanout) Rx() <-chan agentproto.Event { return f.rx }

// Info is the first radio's, once every radio has reported, so the node waits for all of them
func (f *Fanout) Info() *agentproto.RadioInfo {
	for _, r := range f.radios {
		if ri := r.Info(); ri == nil || ri.NodeNum == 0 {
			return nil
		}
	}
	return f.radios[0].Info()
}

// Others are the radios after the first, as the bench shows them in place of the other Pi
func (f *Fanout) Others() []*agentproto.RadioInfo {
	var out []*agentproto.RadioInfo
	for _, r := range f.radios[1:] {
		out = append(out, r.Info())
	}
	return out
}
