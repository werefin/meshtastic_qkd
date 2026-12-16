package link

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"meshtastic_qkd/internal/agentproto"
	"meshtastic_qkd/internal/logx"
)

// Radio is what the rotation needs from the radio side
type Radio interface {
	Prepare(ctx context.Context, key []byte, keyID string, epoch uint64) error
	Fire(ctx context.Context) (string, error)
	Abort(ctx context.Context)
	Apply(ctx context.Context, key []byte, keyID string) error
	Park(ctx context.Context) error
	SetControl(ctx context.Context, key []byte) error
	Send(ctx context.Context, slot string, port uint32, payload []byte) error
	Rx() <-chan agentproto.Event
	Info() *agentproto.RadioInfo
}

// ProcRadio runs qkdradio agent as a child and talks to it over its stdin and stdout, the only path a key takes to the radio
type ProcRadio struct {
	Bin  string
	Args []string
	Log  *logx.Logger

	OnStart func()                 // agent (re)started: the held key must be handed over again
	OnEvent func(agentproto.Event) // settled, restored, connected

	mu      sync.Mutex
	stdin   io.WriteCloser
	nextID  uint64
	waiters map[uint64]chan agentproto.Event
	info    *agentproto.RadioInfo
	rx      chan agentproto.Event
}

func NewProcRadio(bin string, args []string, log *logx.Logger) *ProcRadio {
	return &ProcRadio{Bin: bin, Args: args, Log: log, waiters: map[uint64]chan agentproto.Event{}, rx: make(chan agentproto.Event, 32)}
}

// Run keeps the agent alive until ctx ends; then it closes the agent's stdin, which makes it park the radio, and waits for it
func (p *ProcRadio) Run(ctx context.Context) {
	for ctx.Err() == nil {
		cmd := exec.Command(p.Bin, p.Args...)
		cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
		cmd.Stderr = os.Stderr
		stdin, err := cmd.StdinPipe()
		if err != nil {
			p.Log.Error(logx.TagCfg, "radio agent: %v", err)
			return
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			p.Log.Error(logx.TagCfg, "radio agent: %v", err)
			return
		}
		if err := cmd.Start(); err != nil {
			p.Log.Error(logx.TagCfg, "starting %s: %v", p.Bin, err)
			sleepCtx(ctx, 5*time.Second)
			continue
		}
		p.mu.Lock()
		p.stdin = stdin
		p.mu.Unlock()
		if p.OnStart != nil {
			go p.OnStart()
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			sc := bufio.NewScanner(stdout)
			sc.Buffer(make([]byte, 64*1024), 64*1024)
			for sc.Scan() {
				var ev agentproto.Event
				if json.Unmarshal(sc.Bytes(), &ev) == nil {
					p.dispatch(ev)
				}
			}
			if err := sc.Err(); err != nil { // unread output would block the agent and the Wait below: stop it, the loop restarts it
				p.Log.Error(logx.TagErr, "reading the radio agent: %v; restarting it", err)
				cmd.Process.Kill()
			}
		}()

		select {
		case <-done:
		case <-ctx.Done():
			stdin.Close()
			select {
			case <-done:
			case <-time.After(25 * time.Second):
				cmd.Process.Kill()
				<-done
			}
		}
		err = cmd.Wait()
		p.mu.Lock()
		p.stdin = nil
		for id, ch := range p.waiters {
			ch <- agentproto.Event{Ev: agentproto.EvReply, ID: id, Err: "radio agent exited"}
			delete(p.waiters, id)
		}
		p.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		p.Log.Error(logx.TagCfg, "radio agent exited (%v), restarting", err)
		sleepCtx(ctx, 2*time.Second)
	}
}

func (p *ProcRadio) dispatch(ev agentproto.Event) {
	if ev.Ev == agentproto.EvReply {
		p.mu.Lock()
		ch, ok := p.waiters[ev.ID]
		delete(p.waiters, ev.ID)
		p.mu.Unlock()
		if ok {
			ch <- ev
		}
		return
	}
	switch ev.Ev {
	case agentproto.EvConnected:
		p.mu.Lock()
		p.info = ev.Radio
		p.mu.Unlock()
	case agentproto.EvRx:
		select {
		case p.rx <- ev:
		default:
		}
		return
	}
	if p.OnEvent != nil {
		p.OnEvent(ev)
	}
}

func (p *ProcRadio) call(ctx context.Context, c agentproto.Command, timeout time.Duration) (agentproto.Event, error) {
	ch := make(chan agentproto.Event, 1)
	p.mu.Lock()
	if p.stdin == nil {
		p.mu.Unlock()
		return agentproto.Event{}, errors.New("radio agent not running")
	}
	p.nextID++
	c.ID = p.nextID
	p.waiters[c.ID] = ch
	b, _ := json.Marshal(c)
	_, err := p.stdin.Write(append(b, '\n'))
	agentproto.Wipe(b)
	if err != nil {
		delete(p.waiters, c.ID)
	}
	p.mu.Unlock()
	if err != nil {
		return agentproto.Event{}, fmt.Errorf("radio agent: %w", err)
	}

	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case ev := <-ch:
		if !ev.OK {
			return ev, errors.New(ev.Err)
		}
		return ev, nil
	case <-t.C:
	case <-ctx.Done():
	}
	p.mu.Lock()
	delete(p.waiters, c.ID)
	p.mu.Unlock()
	return agentproto.Event{}, fmt.Errorf("radio agent did not answer %s in %s", c.Cmd, timeout)
}

func (p *ProcRadio) Prepare(ctx context.Context, key []byte, keyID string, epoch uint64) error {
	_, err := p.call(ctx, agentproto.Command{Cmd: agentproto.CmdPrepare, Key: key, KeyID: keyID, Epoch: epoch}, 20*time.Second)
	return err
}

func (p *ProcRadio) Fire(ctx context.Context) (string, error) {
	ev, err := p.call(ctx, agentproto.Command{Cmd: agentproto.CmdGo}, 20*time.Second)
	return ev.KeyFP, err
}

func (p *ProcRadio) Abort(ctx context.Context) {
	p.call(ctx, agentproto.Command{Cmd: agentproto.CmdAbort}, 5*time.Second)
}

func (p *ProcRadio) Apply(ctx context.Context, key []byte, keyID string) error {
	_, err := p.call(ctx, agentproto.Command{Cmd: agentproto.CmdApply, Key: key, KeyID: keyID}, 25*time.Second)
	return err
}

func (p *ProcRadio) Park(ctx context.Context) error {
	_, err := p.call(ctx, agentproto.Command{Cmd: agentproto.CmdPark}, 25*time.Second)
	return err
}

func (p *ProcRadio) SetControl(ctx context.Context, key []byte) error {
	_, err := p.call(ctx, agentproto.Command{Cmd: agentproto.CmdControl, Key: key}, 25*time.Second)
	return err
}

func (p *ProcRadio) Send(ctx context.Context, slot string, port uint32, payload []byte) error {
	_, err := p.call(ctx, agentproto.Command{Cmd: agentproto.CmdSend, Slot: slot, Port: port, Payload: payload}, 10*time.Second)
	return err
}

func (p *ProcRadio) Rx() <-chan agentproto.Event { return p.rx }

func (p *ProcRadio) Info() *agentproto.RadioInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.info
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
