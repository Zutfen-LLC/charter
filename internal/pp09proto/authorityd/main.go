//go:build pp09proto

// authorityd is the SEPARATED continuity-authority daemon for the bounded
// PP09 prototype (round-3 §6). It runs as a DEDICATED synthetic OS identity
// (provisioned by the disposable runners) that owns the authority's key and
// journal files, and serves the narrow authority API over Unix sockets:
//
//	control socket <root>/control.sock  — "open" a fresh named authority
//	                                    (never reused) or "reopen" an
//	                                    existing one (restart semantics);
//	service socket <root>/<name>/authority*.sock — verify / records /
//	    commits / intents / lookup / lookup_intent / attempts /
//	    governing_epoch / expected_scopes / append / pub / deployment.
//
// The service API exposes NO file-level, restore or rewrite operation:
// authority state changes only through verified appends. The ordinary
// domain (the test process holding the ledger, native and receiver
// credentials) reaches the authority ONLY through these sockets; the OS
// enforces the file boundary (the authority directory is 0711 owned by the
// dedicated identity: traversable for socket connections, not listable;
// the key and journal files are 0600).
//
// This is disposable synthetic topology — NOT production custody
// infrastructure. The same-host common-mode compromise limitation is
// preserved and reported: an administrator of the daemon's host/container
// (or the joint compromise of the authority together with the ledger-side
// binding holder) is not independently detectable.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	pp09proto "github.com/Zutfen-LLC/charter/internal/pp09proto"
)

type authority struct {
	mu      sync.Mutex
	name    string
	journal *pp09proto.Journal
	sockets int
}

type server struct {
	mu          sync.Mutex
	root        string
	authorities map[string]*authority
}

func main() {
	root := flag.String("root", "", "authority root directory (owned by the dedicated identity)")
	flag.Parse()
	if *root == "" {
		fmt.Fprintln(os.Stderr, "authorityd: -root is required")
		os.Exit(2)
	}
	if err := os.MkdirAll(*root, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "authorityd: root: %v\n", err)
		os.Exit(1)
	}
	srv := &server{root: *root, authorities: map[string]*authority{}}
	controlPath := filepath.Join(*root, "control.sock")
	l, err := listenSocket(controlPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "authorityd: control socket: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("authorityd: serving control socket at %s\n", controlPath)
	for {
		conn, err := l.Accept()
		if err != nil {
			fmt.Fprintf(os.Stderr, "authorityd: accept: %v\n", err)
			continue
		}
		go srv.serveControl(conn)
	}
}

// listenSocket binds a Unix socket and opens it to every connecting client
// (the API is the boundary; the FILES are not).
func listenSocket(path string) (*net.UnixListener, error) {
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l.(*net.UnixListener), nil
}

// serveControl handles one control-socket connection (open/reopen).
func (s *server) serveControl(conn net.Conn) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req pp09proto.ControlRequest
		var resp pp09proto.ControlResponse
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			resp.Error = "bad request: " + err.Error()
			writeJSON(conn, resp)
			continue
		}
		switch req.Op {
		case "open":
			s.open(&req, &resp)
		case "reopen":
			s.reopen(&req, &resp)
		default:
			resp.Error = "unknown control op " + req.Op
		}
		writeJSON(conn, resp)
	}
}

func (s *server) open(req *pp09proto.ControlRequest, resp *pp09proto.ControlResponse) {
	if req.Name == "" || strings.ContainsAny(req.Name, "/\\") || req.Deployment == "" {
		resp.Error = "open requires a simple name and a deployment identity"
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := filepath.Join(s.root, req.Name)
	if _, err := os.Stat(dir); err == nil {
		resp.Error = "authority name already exists (names are never reused)"
		return
	}
	// 0711: traversable for socket connections, not listable by others.
	if err := os.Mkdir(dir, 0o711); err != nil {
		resp.Error = err.Error()
		return
	}
	if err := os.Chmod(dir, 0o711); err != nil {
		resp.Error = err.Error()
		return
	}
	j, err := pp09proto.NewJournal(dir, req.Deployment, pp09proto.NewMetrics())
	if err != nil {
		resp.Error = err.Error()
		return
	}
	a := &authority{name: req.Name, journal: j}
	s.authorities[req.Name] = a
	socket, err := a.attach()
	if err != nil {
		delete(s.authorities, req.Name)
		resp.Error = err.Error()
		return
	}
	resp.OK = true
	resp.Socket = socket
}

func (s *server) reopen(req *pp09proto.ControlRequest, resp *pp09proto.ControlResponse) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.authorities[req.Name]
	if !ok {
		resp.Error = "no such authority"
		return
	}
	socket, err := a.attach()
	if err != nil {
		resp.Error = err.Error()
		return
	}
	resp.OK = true
	resp.Socket = socket
}

// attach starts a new service socket for an authority (each attach gets
// its own socket file; the authority state is shared and in-process).
func (a *authority) attach() (string, error) {
	a.mu.Lock()
	a.sockets++
	n := a.sockets
	dir := filepath.Dir(a.journal.Path())
	a.mu.Unlock()
	name := "authority.sock"
	if n > 1 {
		name = fmt.Sprintf("authority-%d.sock", n)
	}
	path := filepath.Join(dir, name)
	l, err := listenSocket(path)
	if err != nil {
		return "", err
	}
	go a.serve(l)
	return path, nil
}

func (a *authority) serve(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		go a.serveOne(conn)
	}
}

// serveOne handles one authority service connection: one JSON request per
// line, one JSON response per line.
func (a *authority) serveOne(conn net.Conn) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 8<<20), 8<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req map[string]any
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			writeJSON(conn, map[string]any{"ok": false, "err_class": "other", "error": "bad request: " + err.Error()})
			continue
		}
		writeJSON(conn, a.dispatch(req))
	}
}

func (a *authority) dispatch(req map[string]any) map[string]any {
	op, _ := req["op"].(string)
	str := func(k string) string { v, _ := req[k].(string); return v }
	switch op {
	case "verify":
		rec, err := a.journal.Verify()
		return journalResponse(rec, err)
	case "records":
		records, err := a.journal.Records()
		return recordsResponse(records, err)
	case "commits":
		records, err := a.journal.Commits()
		return recordsResponse(records, err)
	case "intents":
		records, err := a.journal.Intents()
		return recordsResponse(records, err)
	case "lookup":
		rec, ok, err := a.journal.Lookup(str("op_id"))
		if err != nil {
			return errResponse(err)
		}
		if !ok {
			return map[string]any{"ok": true}
		}
		return map[string]any{"ok": true, "rec": rec}
	case "lookup_intent":
		rec, ok, err := a.journal.LookupIntent(str("op_id"))
		if err != nil {
			return errResponse(err)
		}
		if !ok {
			return map[string]any{"ok": true}
		}
		return map[string]any{"ok": true, "rec": rec}
	case "attempts":
		n, err := a.journal.Attempts(str("op_id"))
		if err != nil {
			return errResponse(err)
		}
		return map[string]any{"ok": true, "int": n}
	case "governing_epoch":
		n, err := a.journal.GoverningEpoch()
		if err != nil {
			return errResponse(err)
		}
		return map[string]any{"ok": true, "int": n}
	case "expected_scopes":
		scopes, err := a.journal.ExpectedScopes()
		if err != nil {
			return errResponse(err)
		}
		return map[string]any{"ok": true, "strs": scopes}
	case "append":
		raw, err := json.Marshal(req["rec"])
		if err != nil {
			return errResponse(err)
		}
		var rec pp09proto.JournalRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return errResponse(err)
		}
		appended, err := a.journal.Append(rec)
		if err != nil {
			return errResponse(err)
		}
		return map[string]any{"ok": true, "rec": appended}
	case "pub":
		return map[string]any{"ok": true, "str": a.journal.AuthorityPubHex()}
	case "deployment":
		return map[string]any{"ok": true, "str": a.journal.Deployment()}
	default:
		return map[string]any{"ok": false, "err_class": "other", "error": "unknown op " + op}
	}
}

func errResponse(err error) map[string]any {
	class := classify(err)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	return map[string]any{"ok": false, "err_class": class, "error": msg}
}

func classify(err error) string {
	switch {
	case pp09proto.IsUnavailable(err):
		return "unavailable"
	case pp09proto.IsMissingState(err):
		return "missing"
	case pp09proto.IsChainFailure(err):
		return "chain"
	case pp09proto.IsAuthorityFailure(err):
		return "authority"
	default:
		return "other"
	}
}

func journalResponse(rec pp09proto.JournalRecord, err error) map[string]any {
	if err != nil {
		return errResponse(err)
	}
	return map[string]any{"ok": true, "rec": rec}
}

func recordsResponse(records []pp09proto.JournalRecord, err error) map[string]any {
	if err != nil {
		return errResponse(err)
	}
	if records == nil {
		records = []pp09proto.JournalRecord{}
	}
	return map[string]any{"ok": true, "records": records}
}

func writeJSON(conn net.Conn, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		return
	}
	_, _ = conn.Write(append(body, '\n'))
}
