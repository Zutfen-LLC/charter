//go:build pp10continuity && pp10drill

package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
)

const q07ProcessSelector = "^TestPP10Q07ProcessTransport$"
const q07ProcessOptIn = "PP10_Q07_PROCESS_CHILD"
const q07ProcessParentOptIn = "PP10_Q07_PROCESS_TRANSPORT"

type q07Command struct {
	Op string `json:"op"`
}
type q07Reply struct {
	Op          string `json:"op"`
	PID         int    `json:"pid"`
	Fingerprint string `json:"fingerprint"`
}

// The key is created and retained only in this process. Neither commands nor
// replies contain key material; the only identity crossing the pipe is public.
func q07ProcessChild() error {
	if len(os.Args) != 2 || os.Args[1] != "-test.run="+q07ProcessSelector {
		return fmt.Errorf("invalid child selector")
	}
	input := os.NewFile(3, "q07-control")
	output := os.NewFile(4, "q07-replies")
	if input == nil || output == nil {
		return fmt.Errorf("missing pipes")
	}
	defer input.Close()
	defer output.Close()
	key, err := authority.GenerateLineageKey()
	if err != nil {
		return fmt.Errorf("key generation failed")
	}
	enc := json.NewEncoder(output)
	dec := json.NewDecoder(input)
	dec.DisallowUnknownFields()
	reply := func(op string) error { return enc.Encode(q07Reply{op, os.Getpid(), key.Digest().String()}) }
	if err = reply("ready"); err != nil {
		return err
	}
	for {
		var cmd q07Command
		if err = dec.Decode(&cmd); err != nil {
			return err
		}
		switch cmd.Op {
		case "ping":
			if err = reply("pong"); err != nil {
				return err
			}
		case "stop":
			return reply("stopped")
		default:
			return fmt.Errorf("invalid command")
		}
	}
}

type q07Process struct {
	cmd    *exec.Cmd
	input  *os.File
	output *os.File
	dec    *json.Decoder
	done   chan error
	cancel context.CancelFunc
	waited bool
}

func q07StartProcess(t *testing.T) *q07Process {
	t.Helper()
	childIn, parentOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	parentIn, childOut, err := os.Pipe()
	if err != nil {
		childIn.Close()
		parentOut.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run="+q07ProcessSelector)
	cmd.Env = []string{q07ProcessOptIn + "=1"}
	cmd.ExtraFiles = []*os.File{childIn, childOut}
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err = cmd.Start(); err != nil {
		cancel()
		childIn.Close()
		parentOut.Close()
		parentIn.Close()
		childOut.Close()
		t.Fatal(err)
	}
	childIn.Close()
	childOut.Close()
	p := &q07Process{cmd: cmd, input: parentOut, output: parentIn, dec: json.NewDecoder(parentIn), done: make(chan error, 1), cancel: cancel}
	p.dec.DisallowUnknownFields()
	go func() { p.done <- cmd.Wait() }()
	t.Cleanup(func() {
		p.input.Close()
		p.output.Close()
		p.cancel()
		if p.waited {
			return
		}
		select {
		case <-p.done:
		case <-time.After(2 * time.Second):
			_ = p.cmd.Process.Kill()
			select {
			case <-p.done:
			case <-time.After(2 * time.Second):
				t.Error("child wait did not finish")
			}
		}
	})
	return p
}

func (p *q07Process) receive(t *testing.T, op string) q07Reply {
	t.Helper()
	type result struct {
		reply q07Reply
		err   error
	}
	ch := make(chan result, 1)
	go func() { var r q07Reply; err := p.dec.Decode(&r); ch <- result{r, err} }()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("child reply: %v", res.err)
		}
		r := res.reply
		digest, err := hex.DecodeString(r.Fingerprint)
		if r.Op != op || r.PID != p.cmd.Process.Pid || r.PID == os.Getpid() || err != nil || len(digest) != 32 || r.Fingerprint != strings.ToLower(r.Fingerprint) {
			t.Fatal("invalid child reply identity")
		}
		return r
	case <-time.After(8 * time.Second):
		t.Fatal("child reply timed out")
		return q07Reply{}
	}
}

func (p *q07Process) send(t *testing.T, op string) {
	t.Helper()
	if err := json.NewEncoder(p.input).Encode(q07Command{Op: op}); err != nil {
		t.Fatalf("child command failed: %v", err)
	}
}

func TestPP10Q07ProcessTransport(t *testing.T) {
	if value, present := os.LookupEnv(q07ProcessOptIn); present {
		if value != "1" {
			t.Fatal("invalid child opt-in")
		}
		if err := q07ProcessChild(); err != nil {
			t.Fatal("child protocol failed")
		}
		return
	}
	value, present := os.LookupEnv(q07ProcessParentOptIn)
	if !present {
		t.Skip("transport parent opt-in not set")
	}
	if value != "1" {
		t.Fatal("invalid transport parent opt-in")
	}
	a, b := q07StartProcess(t), q07StartProcess(t)
	ar, br := a.receive(t, "ready"), b.receive(t, "ready")
	if ar.PID == br.PID || ar.Fingerprint == br.Fingerprint {
		t.Fatal("independent children shared identity")
	}
	for _, item := range []struct {
		p     *q07Process
		ready q07Reply
	}{{a, ar}, {b, br}} {
		item.p.send(t, "ping")
		r := item.p.receive(t, "pong")
		if r.Fingerprint != item.ready.Fingerprint || r.PID != item.ready.PID {
			t.Fatal("child identity changed")
		}
		item.p.send(t, "stop")
		r = item.p.receive(t, "stopped")
		if r.Fingerprint != item.ready.Fingerprint || r.PID != item.ready.PID {
			t.Fatal("child identity changed on stop")
		}
		select {
		case err := <-item.p.done:
			item.p.waited = true
			if err != nil {
				t.Fatal("child did not exit successfully")
			}
		case <-time.After(8 * time.Second):
			t.Fatal("child exit timed out")
		}
	}
}
