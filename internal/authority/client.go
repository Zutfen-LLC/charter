// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// Client is a serving or guarded-operator peer of the AC. The serving
// instance pins the genesis digest and verifying key in configuration that
// lives outside both stores (T2, T3).
type Client struct {
	http         *http.Client
	endpoint     string
	deployment   string
	genesis      Digest
	verifyingKey ed25519.PublicKey
	lineage      *LineageKey
	operator     *OperatorKey
	nonce        atomic.Uint64
}

// NewClient pins the deployment identity for a peer. transport may be a
// unix-socket dialer or a mutual-TLS *http.Transport.
func NewClient(endpoint, deployment string, genesis Digest, verifyingKey ed25519.PublicKey, transport http.RoundTripper) *Client {
	c := &Client{endpoint: endpoint, deployment: deployment, genesis: genesis, verifyingKey: verifyingKey, nonce: atomic.Uint64{}}
	c.http = &http.Client{Transport: transport, Timeout: 4 * time.Second}
	// The nonce is seeded from wall time, not randomness: a restarted
	// client's first nonce must exceed the previous client's high-water or
	// the AC's replay protection would refuse every other restart (~50%
	// with a random seed). Wall time is monotonic in practice and a
	// replayed peer still carries a nonce below the high-water.
	c.nonce.Store(uint64(time.Now().UnixNano()))
	return c
}

// WithLineage binds the serving lineage key (challenge–response proofs).
func (c *Client) WithLineage(k *LineageKey) *Client { c.lineage = k; return c }

// WithOperator binds the guarded operator credential (D-8).
func (c *Client) WithOperator(k *OperatorKey) *Client { c.operator = k; return c }

// Deployment returns the pinned deployment identity (T3).
func (c *Client) Deployment() string { return c.deployment }

// Genesis returns the pinned genesis digest (T2).
func (c *Client) Genesis() Digest { return c.genesis }

// UnixTransport dials a local AC socket (development/CI only; D-1).
func UnixTransport(path string) http.RoundTripper {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
	}
}

// peer signs the request-bound proof. The request is the exact content
// about to be submitted (Peer is ignored by the digest); head and chain
// reads pass the same stub the server reconstructs.
func (c *Client) peer(req *AppendRequest, op string) (PeerAuth, error) {
	request := bindRequest(op, req)
	tenant := req.TenantID
	switch {
	case c.lineage != nil && c.operator == nil:
		return PeerAuth{Lineage: sigPtr(SignLineageProof(c.lineage, c.deployment, tenant, op, request, c.nonce.Add(1)))}, nil
	case c.operator != nil && c.lineage == nil:
		return PeerAuth{Operator: sigPtr(c.operator.Sign(c.deployment, tenant, op, request, c.nonce.Add(1)))}, nil
	}
	return PeerAuth{}, fmt.Errorf("authority: client has no exactly-one peer credential")
}

func sigPtr[T any](v T) *T { return &v }

func (c *Client) post(ctx context.Context, path string, body, into any) error {
	encoded, err := jsonMarshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+path, bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		if err := jsonDecode(resp.Body, into); err != nil {
			return err
		}
		return nil
	}
	var apiErr errorResponse
	if err := jsonDecode(io.LimitReader(resp.Body, 1<<20), &apiErr); err == nil && apiErr.Code != "" {
		return &APIError{Code: apiErr.Code, Detail: apiErr.Detail, Head: apiErr.Head}
	}
	return fmt.Errorf("authority: AC returned %d", resp.StatusCode)
}

// Append submits one conditional append. ExpectedSlot and
// ExpectedAuthorityHead are the caller's CAS view.
func (c *Client) Append(ctx context.Context, req *AppendRequest) (*Record, HeadInfo, error) {
	peer, err := c.peer(req, "append")
	if err != nil {
		return nil, HeadInfo{}, err
	}
	req.Peer = peer
	var out AppendResponse
	if err := c.post(ctx, "/append", req, &out); err != nil {
		return nil, HeadInfo{}, err
	}
	if err := c.verifyRecord(&out.Record); err != nil {
		return nil, HeadInfo{}, err
	}
	return &out.Record, out.Head, nil
}

// Head reads the gated head snapshot (C7 enforcing on the AC side).
func (c *Client) Head(ctx context.Context, tenant string) (HeadInfo, error) {
	peer, err := c.peer(&AppendRequest{TenantID: tenant, Kind: KindIntent}, "head")
	if err != nil {
		return HeadInfo{}, err
	}
	var info HeadInfo
	err = c.post(ctx, "/head", &HeadRequest{Peer: peer, TenantID: tenant}, &info)
	var api *APIError
	if errors.As(err, &api) && api.Head != nil {
		if api.Head.GenesisDigest != c.genesis {
			return *api.Head, &APIError{Code: "forbidden", Detail: "genesis mismatch"}
		}
		return *api.Head, err
	}
	if err != nil {
		return HeadInfo{}, err
	}
	if info.GenesisDigest != c.genesis {
		return info, &APIError{Code: "forbidden", Detail: "genesis mismatch"}
	}
	return info, nil
}

// Chain reads the records above sinceSlot (read-only).
func (c *Client) Chain(ctx context.Context, tenant string, sinceSlot uint64) ([]Record, error) {
	// The stub mirrors the server's chain authentication (SinceSlot is
	// carried in Position) so the request digests agree.
	peer, err := c.peer(&AppendRequest{TenantID: tenant, Kind: KindIntent, Position: sinceSlot}, "record")
	if err != nil {
		return nil, err
	}
	var out chainResponse
	if err := c.post(ctx, "/chain", &ChainRequest{Peer: peer, TenantID: tenant, SinceSlot: sinceSlot}, &out); err != nil {
		return nil, err
	}
	for i := range out.Records {
		if err := c.verifyRecord(&out.Records[i]); err != nil {
			return nil, err
		}
	}
	return out.Records, nil
}

// verifyRecord checks the AC signature and deployment binding of every
// record the client accepts (defense in depth for C4).
func (c *Client) verifyRecord(r *Record) error {
	if r.DeploymentID != c.deployment {
		return fmt.Errorf("authority: record from foreign deployment")
	}
	if r.DigestOf() != r.Digest || !r.VerifySignature(c.verifyingKey) {
		return fmt.Errorf("authority: record does not verify under the pinned key")
	}
	return nil
}

// VerifyChain is the client-side C4 check: every record links to the next,
// starts from the pinned genesis, and verifies under the pinned key.
func (c *Client) VerifyChain(records []Record, head HeadInfo) error {
	var prev Digest = c.genesis
	if len(records) > 0 && records[0].Slot != 1 {
		// Caller passed a suffix; verify against the slot head only.
		prev = Digest{}
	}
	var authority uint64
	for i := range records {
		r := &records[i]
		if r.DeploymentID != c.deployment || r.DigestOf() != r.Digest || !r.VerifySignature(c.verifyingKey) {
			return fmt.Errorf("authority: chain record %d does not verify", r.Slot)
		}
		if prev != (Digest{}) && r.PrevDigest != prev {
			return fmt.Errorf("authority: chain break at slot %d", r.Slot)
		}
		if r.Slot > head.SlotHead {
			return fmt.Errorf("authority: record above the head slot")
		}
		if r.Kind.IsAuthority() {
			if r.Position != authority+1 {
				return fmt.Errorf("authority: position gap at slot %d", r.Slot)
			}
			authority = r.Position
		}
		prev = r.Digest
	}
	if authority != head.AuthorityHead {
		return fmt.Errorf("authority: chain authority head %d disagrees with head %d", authority, head.AuthorityHead)
	}
	return nil
}
