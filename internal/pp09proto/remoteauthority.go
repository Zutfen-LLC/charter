//go:build pp09proto

package pp09proto

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
)

// RemoteJournal is the client side of the SEPARATED continuity authority
// (round-3 §6): the authority daemon process — running as a dedicated
// synthetic OS identity that owns the authority's key and journal files —
// serves the narrow authority API over a Unix socket, and this client
// implements the full Continuity contract against it. The ordinary-domain
// process (ledger + native + receiver + service) never holds the authority
// key, never touches the authority's files, and cannot restore or rewrite
// authority state through the service API (no such operation exists).
//
// The authority-side socket path and the access modes are provisioned by
// the disposable runners (scripts/pp09-prototype/run.sh and run-pinned.sh):
// the authority directory is owned by the dedicated identity with mode
// 0711 (traversable for socket connections, not listable), the key and
// journal files are 0600 owned by that identity, and the sockets are 0666.
// The boundary is enforced by the OS (permission denied for the ordinary
// identity), not by convention.
type RemoteJournal struct {
	socket   string
	mu       sync.Mutex
	_version string
}

// ControlRequest is one control-socket request to the authority daemon
// (open a fresh named authority / reopen an existing one).
type ControlRequest struct {
	Op         string `json:"op"`
	Name       string `json:"name,omitempty"`
	Deployment string `json:"deployment,omitempty"`
}

// ControlResponse is one control-socket response from the authority daemon.
type ControlResponse struct {
	OK     bool   `json:"ok"`
	Socket string `json:"socket,omitempty"`
	Error  string `json:"error,omitempty"`
}

// authorityRequest is one line of the authority service protocol.
type authorityRequest struct {
	Op         string         `json:"op"`
	OpID       string         `json:"op_id,omitempty"`
	Rec        *JournalRecord `json:"rec,omitempty"`
	Name       string         `json:"name,omitempty"`
	Deployment string         `json:"deployment,omitempty"`
}

// authorityResponse is one line of the authority service protocol.
type authorityResponse struct {
	OK       bool            `json:"ok"`
	Error    string          `json:"error,omitempty"`
	ErrClass string          `json:"err_class,omitempty"`
	Rec      *JournalRecord  `json:"rec,omitempty"`
	Records  []JournalRecord `json:"records,omitempty"`
	Found    bool            `json:"found,omitempty"`
	Int      int64           `json:"int,omitempty"`
	Str      string          `json:"str,omitempty"`
	Strs     []string        `json:"strs,omitempty"`
	Socket   string          `json:"socket,omitempty"`
}

// classifyAuthorityError maps an authority-side error to its wire class.
func classifyAuthorityError(err error) string {
	switch {
	case err == nil:
		return ""
	case IsUnavailable(err):
		return "unavailable"
	case IsMissingState(err):
		return "missing"
	case IsChainFailure(err):
		return "chain"
	case IsAuthorityFailure(err):
		return "authority"
	default:
		return "other"
	}
}

// mapAuthorityError restores the package sentinel classes from the wire.
func mapAuthorityError(class, msg string) error {
	switch class {
	case "unavailable":
		return errJournalUnavailable
	case "missing":
		return errJournalMissing
	case "chain":
		return fmt.Errorf("%w: %s", errJournalChain, msg)
	case "authority":
		return fmt.Errorf("%w: %s", errJournalAuthority, msg)
	default:
		return errors.New(msg)
	}
}

// authorityRPC performs one request/response round trip on the authority
// service socket.
func authorityRPC(socket string, req authorityRequest) (*authorityResponse, error) {
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(body, '\n')); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return nil, err
	}
	var resp authorityResponse
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		if resp.ErrClass == "" && resp.Error != "" {
			// Older shape: a classified prefix in the message.
			if i := strings.Index(resp.Error, ": "); i > 0 {
				resp.ErrClass = resp.Error[:i]
				resp.Error = resp.Error[i+2:]
			}
		}
		return nil, mapAuthorityError(resp.ErrClass, resp.Error)
	}
	return &resp, nil
}

// OpenRemoteAuthority asks the authority daemon (control socket) to create
// a FRESH authority for name/deployment and returns the client for its
// service socket. Names are never reused within a daemon run.
func OpenRemoteAuthority(controlPath, name, deployment string) (*RemoteJournal, error) {
	resp, err := authorityRPC(controlPath, authorityRequest{Op: "open", Name: name, Deployment: deployment})
	if err != nil {
		return nil, err
	}
	if resp.Socket == "" {
		return nil, errors.New("pp09proto: authority daemon did not return a service socket")
	}
	return &RemoteJournal{socket: resp.Socket}, nil
}

// ReopenRemoteAuthority attaches a NEW service socket to an EXISTING
// authority (the authority-side restart/reopen path, round-3 §3 C2.7).
func ReopenRemoteAuthority(controlPath, name string) (*RemoteJournal, error) {
	resp, err := authorityRPC(controlPath, authorityRequest{Op: "reopen", Name: name})
	if err != nil {
		return nil, err
	}
	if resp.Socket == "" {
		return nil, errors.New("pp09proto: authority daemon did not return a service socket")
	}
	return &RemoteJournal{socket: resp.Socket}, nil
}

// AuthdRoot reports the runner-provisioned authority root (the control
// socket lives at <root>/control.sock). Empty when the separated authority
// is not provisioned (the bounded separation tests skip in that case).
func AuthdRoot() string { return os.Getenv("PP09_PROTO_AUTHD_ROOT") }

func (r *RemoteJournal) call(req authorityRequest) (*authorityResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return authorityRPC(r.socket, req)
}

// Verify reads the journal back through the authority and returns the
// verified frontier record.
func (r *RemoteJournal) Verify() (JournalRecord, error) {
	resp, err := r.call(authorityRequest{Op: "verify"})
	if err != nil {
		return JournalRecord{}, err
	}
	if resp.Rec == nil {
		return JournalRecord{}, nil
	}
	return *resp.Rec, nil
}

// Records returns a copy of all verified records.
func (r *RemoteJournal) Records() ([]JournalRecord, error) {
	resp, err := r.call(authorityRequest{Op: "records"})
	if err != nil {
		return nil, err
	}
	return resp.Records, nil
}

// VerifiedRecords returns the authority's verified records (read-only view).
func (r *RemoteJournal) VerifiedRecords() ([]JournalRecord, error) {
	resp, err := r.call(authorityRequest{Op: "records"})
	if err != nil {
		return nil, err
	}
	return resp.Records, nil
}

// Commits returns all commit records in order.
func (r *RemoteJournal) Commits() ([]JournalRecord, error) {
	resp, err := r.call(authorityRequest{Op: "commits"})
	if err != nil {
		return nil, err
	}
	return resp.Records, nil
}

// Intents returns all write-ahead intent records in order.
func (r *RemoteJournal) Intents() ([]JournalRecord, error) {
	resp, err := r.call(authorityRequest{Op: "intents"})
	if err != nil {
		return nil, err
	}
	return resp.Records, nil
}

// Lookup returns the commit record for opID, if present (verified).
func (r *RemoteJournal) Lookup(opID string) (JournalRecord, bool, error) {
	resp, err := r.call(authorityRequest{Op: "lookup", OpID: opID})
	if err != nil {
		return JournalRecord{}, false, err
	}
	if resp.Rec == nil {
		return JournalRecord{}, false, nil
	}
	return *resp.Rec, true, nil
}

// LookupIntent returns the write-ahead intent record for opID, if present.
func (r *RemoteJournal) LookupIntent(opID string) (JournalRecord, bool, error) {
	resp, err := r.call(authorityRequest{Op: "lookup_intent", OpID: opID})
	if err != nil {
		return JournalRecord{}, false, err
	}
	if resp.Rec == nil {
		return JournalRecord{}, false, nil
	}
	return *resp.Rec, true, nil
}

// Attempts returns the durable physical write attempt count for opID.
func (r *RemoteJournal) Attempts(opID string) (int64, error) {
	resp, err := r.call(authorityRequest{Op: "attempts", OpID: opID})
	if err != nil {
		return 0, err
	}
	return resp.Int, nil
}

// GoverningEpoch derives the current governing epoch from the authority's
// governing-state records.
func (r *RemoteJournal) GoverningEpoch() (int64, error) {
	resp, err := r.call(authorityRequest{Op: "governing_epoch"})
	if err != nil {
		return 0, err
	}
	return resp.Int, nil
}

// ExpectedScopes returns the distinct scopes the authority proves.
func (r *RemoteJournal) ExpectedScopes() ([]string, error) {
	resp, err := r.call(authorityRequest{Op: "expected_scopes"})
	if err != nil {
		return nil, err
	}
	return resp.Strs, nil
}

// Append writes one record durably through the authority (the authority
// assigns sequence, chain digest, deployment binding and signature).
func (r *RemoteJournal) Append(rec JournalRecord) (JournalRecord, error) {
	resp, err := r.call(authorityRequest{Op: "append", Rec: &rec})
	if err != nil {
		return rec, err
	}
	if resp.Rec == nil {
		return rec, errors.New("pp09proto: authority append did not return the appended record")
	}
	return *resp.Rec, nil
}

// AuthorityPubHex reports the authority's public verification key.
func (r *RemoteJournal) AuthorityPubHex() string {
	resp, err := r.call(authorityRequest{Op: "pub"})
	if err != nil {
		return ""
	}
	return resp.Str
}

// Deployment reports the deployment identity this authority serves.
func (r *RemoteJournal) Deployment() string {
	resp, err := r.call(authorityRequest{Op: "deployment"})
	if err != nil {
		return ""
	}
	return resp.Str
}

// Close is a no-op (each call opens its own connection).
func (r *RemoteJournal) Close() error { return nil }

// compile-time interface conformance.
var _ Continuity = (*RemoteJournal)(nil)
