//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func TestPP10Q30ACKLossInterleaveNative(t *testing.T) {
	r := newPP10NativeDrillRig(t)
	fx := newPP10DrillFixture(t, r, r.lineage)
	original := fx.operator
	surfaces := pp10AllSurfaces(t, fx)
	target, disabledEpoch := pp10Q30PrepareDisabledUser(t, fx)
	priorImage := pp10Q30ImageState(t, fx, target)

	drop := &pp10DropCompletionACK{base: r.transport, dropped: make(chan struct{})}
	client := pp10NewOperatorClient(r, fx, drop)
	svc, err := recovery.NewService(client, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	var barrier pp10BarrierReceipt
	pp10CompleteEmptyRecovery(t, fx, svc, id, generation, &barrier)
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, id, generation); err == nil {
		t.Fatal("completion ACK-loss seam returned success")
	}
	select {
	case <-drop.dropped:
	default:
		t.Fatal("completion append was not acknowledged as lost after durable append")
	}
	completed, err := original.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("original authenticated operator could not read durable completion: %v", err)
	}
	if completed.ControlSlot != (authority.ControlSlot{}) || completed.RecoveryActive || completed.CompletionCount != 1 || completed.CompletionRoot == authority.ZeroDigest {
		t.Fatalf("durable completion state incorrect: slot=%+v active=%t count=%d", completed.ControlSlot, completed.RecoveryActive, completed.CompletionCount)
	}
	if client != original || client != fx.operator {
		t.Fatal("operator transport seam replaced the fixture client")
	}
	completionRoot := completed.CompletionRoot
	pp10ReopenAfterQualification(t, fx, barrier)
	pp10Q30CheckUserState(t, fx, target, true, disabledEpoch)

	chainPause := &pp10ChainPause{base: r.transport, arrived: make(chan struct{}), release: make(chan struct{})}
	pp10NewOperatorClient(r, fx, chainPause)
	lookupCtx, cancelLookup := context.WithTimeout(fx.http.ctx, 30*time.Second)
	lookupDone := make(chan error, 1)
	joined := false
	t.Cleanup(func() {
		cancelLookup()
		select {
		case <-chainPause.release:
		default:
			close(chainPause.release)
		}
		if !joined {
			select {
			case <-lookupDone:
			case <-time.After(5 * time.Second):
				t.Error("Q-30 exact lookup worker cleanup did not join")
			}
		}
	})
	go func() { lookupDone <- svc.Complete(lookupCtx, fx.http.e.tenant, id, generation) }()
	select {
	case <-chainPause.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-30 exact completion lookup did not reach chain read")
	}
	advanced := pp10Q30AdvanceFrontier(t, fx, target, completed)
	pp10Q30CheckUserState(t, fx, target, false, disabledEpoch+1)
	close(chainPause.release)
	var staleErr error
	select {
	case staleErr = <-lookupDone:
		joined = true
	case <-time.After(10 * time.Second):
		t.Fatal("Q-30 stale exact lookup did not finish after release")
	}
	if staleErr == nil || staleErr.Error() != "historical completion cannot prove current acknowledged image" || strings.Contains(strings.ToLower(staleErr.Error()), "nonce") || strings.Contains(strings.ToLower(staleErr.Error()), "unauthorized") {
		t.Fatalf("Q-30 held snapshot did not produce the intended stale-snapshot refusal: %v", staleErr)
	}
	beforeRetry := pp10Q30ImageState(t, fx, target)
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, id, generation); err != nil {
		t.Fatalf("Q-30 fresh exact completion retry: %v", err)
	}
	if pp10Q30ImageState(t, fx, target) != beforeRetry || beforeRetry == priorImage {
		t.Fatal("Q-30 completion retry changed durable table/sequence image")
	}
	finalHead, err := original.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || finalHead.CompletionRoot != completionRoot || finalHead.AuthorityHead != advanced.AuthorityHead {
		t.Fatalf("Q-30 completion root/frontier changed after exact retry: %v", err)
	}
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusOK)
	}
}

type pp10CloseObservedBody struct {
	io.Reader
	closed chan struct{}
	once   sync.Once
}

func (b *pp10CloseObservedBody) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

func TestPP10ChainPauseOnlyFirstResponse(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	base := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(rune('0' + n)))), Request: req}, nil
	})
	pause := &pp10ChainPause{base: base, arrived: make(chan struct{}), release: make(chan struct{})}
	requestCtx, cancelRequests := context.WithCancel(context.Background())
	request := func() *http.Request {
		return (&http.Request{Method: http.MethodGet, URL: mustURL(t, "http://ac/chain"), Header: make(http.Header), Body: http.NoBody}).WithContext(requestCtx)
	}
	firstDone := make(chan error, 1)
	secondDone := make(chan error, 1)
	firstJoined, secondJoined, secondStarted := false, false, false
	t.Cleanup(func() {
		cancelRequests()
		select {
		case <-pause.release:
		default:
			close(pause.release)
		}
		if !firstJoined {
			select {
			case <-firstDone:
			case <-time.After(5 * time.Second):
				t.Error("first chain worker cleanup did not join")
			}
		}
		if secondStarted && !secondJoined {
			select {
			case <-secondDone:
			case <-time.After(5 * time.Second):
				t.Error("second chain worker cleanup did not join")
			}
		}
	})
	go func() {
		response, err := pause.RoundTrip(request())
		if response != nil {
			_ = response.Body.Close()
		}
		firstDone <- err
	}()
	select {
	case <-pause.arrived:
	case <-time.After(2 * time.Second):
		t.Fatal("first /chain response did not reach pause")
	}
	secondStarted = true
	go func() {
		response, err := pause.RoundTrip(request())
		if response != nil {
			_ = response.Body.Close()
		}
		secondDone <- err
	}()
	select {
	case err := <-secondDone:
		secondJoined = true
		if err != nil {
			t.Fatalf("second /chain request failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second /chain response was blocked behind the first held response")
	}
	close(pause.release)
	select {
	case err := <-firstDone:
		firstJoined = true
		if err != nil {
			t.Fatalf("first /chain request failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first /chain worker did not join after release")
	}

	// Cancellation must close the response already obtained from the base
	// transport and must not leave later /chain calls parked.
	closed := make(chan struct{})
	cancelCalls := 0
	cancelPause := &pp10ChainPause{base: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		cancelCalls++
		var body io.ReadCloser = io.NopCloser(strings.NewReader("later"))
		if cancelCalls == 1 {
			body = &pp10CloseObservedBody{Reader: strings.NewReader("held"), closed: closed}
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: body, Request: req}, nil
	}), arrived: make(chan struct{}), release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	cancelDone := make(chan error, 1)
	cancelJoined := false
	t.Cleanup(func() {
		cancel()
		if !cancelJoined {
			select {
			case <-cancelDone:
			case <-time.After(5 * time.Second):
				t.Error("cancelled chain worker cleanup did not join")
			}
		}
	})
	go func() { _, err := cancelPause.RoundTrip(request().WithContext(ctx)); cancelDone <- err }()
	select {
	case <-cancelPause.arrived:
	case <-time.After(2 * time.Second):
		t.Fatal("cancel control did not reach pause")
	}
	cancel()
	select {
	case err := <-cancelDone:
		cancelJoined = true
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel result = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled chain response did not return")
	}
	select {
	case <-closed:
	default:
		t.Fatal("cancelled pause did not close the held response body")
	}
	later, err := cancelPause.RoundTrip(request())
	if err != nil {
		t.Fatalf("later chain response blocked or failed after cancellation: %v", err)
	}
	_ = later.Body.Close()
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func newPP10NativeDrillRig(t *testing.T) *drillRig {
	t.Helper()
	dir := t.TempDir()
	op, err := authority.GenerateOperatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := authority.Provision(dir, "charter74-q30-native", op.Public)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := authority.NewServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "ac.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	httpServer := &http.Server{Handler: srv.Handler()}
	go func() { _ = httpServer.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
		_ = ln.Close()
	})
	vk, err := authority.ParseKey(genesis.VerifyingKey)
	if err != nil {
		t.Fatal(err)
	}
	lineage, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	transport := authority.UnixTransport(sock)
	return &drillRig{acURL: "http://ac/", transport: transport, op: op, lineage: lineage, genesis: genesis, vk: vk}
}
