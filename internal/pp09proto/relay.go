//go:build pp09proto

package pp09proto

import (
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"sync"
)

// Relay is a counting, fault-injecting reverse proxy in front of the real
// pinned native server. It never fabricates native state: the only faults it
// can inject are failing an exact-version read for a chosen (key, version)
// pair before it reaches storage, and dropping an upstream PUT response
// after the real server has answered. Everything else passes through
// unchanged to real storage.
type Relay struct {
	metrics *Metrics

	mu          sync.Mutex
	failReads   map[string]int // "key\x00version" -> remaining failures (<0 = forever)
	dropPuts    map[string]int // key -> remaining PUT-response drops
	dropPutReqs map[string]int // key -> remaining PUT-request drops (round-3 §4 envelope control: the request never reaches storage, the outcome is genuinely ambiguous)

	srv  *http.Server
	urlS string
}

// newRelay starts the counting relay on a loopback ephemeral port.
func newRelay(target *url.URL, m *Metrics) (*Relay, error) {
	r := &Relay{metrics: m, failReads: map[string]int{}, dropPuts: map[string]int{}, dropPutReqs: map[string]int{}}
	proxy := httputil.NewSingleHostReverseProxy(target)
	// Keep-alives are disabled toward the backend: a restarted native
	// instance (rollback drills) otherwise strands the pooled relay
	// connections, and the prototype has no idle-connection reaper.
	proxy.Transport = &http.Transport{DisableKeepAlives: true}
	proxy.ModifyResponse = func(resp *http.Response) error {
		if resp.Request != nil && resp.Request.Method == http.MethodPut {
			key := objectKey(resp.Request)
			r.mu.Lock()
			remaining := r.dropPuts[key]
			if remaining != 0 {
				r.dropPuts[key] = remaining - 1
			}
			r.mu.Unlock()
			if remaining != 0 {
				r.metrics.add("relay_dropped_put_acks", 1)
				return errors.New("relay: drop synthetic PUT response")
			}
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		if h, ok := w.(http.Hijacker); ok {
			if conn, _, err := h.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		key := objectKey(req)
		r.count(req.Method, key)
		// Round-3 §4: optionally drop the PUT REQUEST before it reaches
		// storage (a genuinely ambiguous outcome: the caller cannot know
		// whether the write landed — here it did not).
		if req.Method == http.MethodPut && key != "" {
			r.mu.Lock()
			remaining, armed := r.dropPutReqs[key]
			if armed && remaining != 0 {
				r.dropPutReqs[key] = remaining - 1
			}
			r.mu.Unlock()
			if armed && remaining != 0 {
				r.metrics.add("relay_dropped_put_requests", 1)
				if h, ok := w.(http.Hijacker); ok {
					if conn, _, err := h.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
				http.Error(w, "relay: dropped PUT request", http.StatusBadGateway)
				return
			}
		}
		if (req.Method == http.MethodGet || req.Method == http.MethodHead) && key != "" {
			version := req.URL.Query().Get("versionId")
			if version != "" {
				r.mu.Lock()
				remaining, armed := r.failReads[key+"\x00"+version]
				if armed && remaining != 0 {
					r.failReads[key+"\x00"+version] = remaining - 1
				}
				r.mu.Unlock()
				if armed && remaining != 0 {
					r.metrics.add("relay_injected_read_failures", 1)
					http.Error(w, "relay: injected exact-version read failure", http.StatusInternalServerError)
					return
				}
			}
		}
		proxy.ServeHTTP(w, req)
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	r.srv = &http.Server{Handler: handler}
	r.urlS = "http://" + l.Addr().String()
	go func() { _ = r.srv.Serve(l) }()
	return r, nil
}

// URL is the relay endpoint the clients use.
func (r *Relay) URL() string { return r.urlS }

// FailRead arms n exact-version read failures for key/version (n<0 means
// until disarmed). The failure happens before the request reaches storage.
func (r *Relay) FailRead(key, version string, n int) {
	r.mu.Lock()
	r.failReads[key+"\x00"+version] = n
	r.mu.Unlock()
}

// DisarmRead clears an armed read failure.
func (r *Relay) DisarmRead(key, version string) {
	r.mu.Lock()
	delete(r.failReads, key+"\x00"+version)
	r.mu.Unlock()
}

// DropPutAck arms n dropped PUT responses for key (the real server still
// commits the write).
func (r *Relay) DropPutAck(key string, n int) {
	r.mu.Lock()
	r.dropPuts[key] = n
	r.mu.Unlock()
}

// DropPutRequests arms n dropped PUT REQUESTS for key (round-3 §4: the
// request never reaches storage; the outcome is genuinely ambiguous and
// the write does not land). The transport classifies the connection loss
// on a conditional create as an ambiguous outcome, which drives the
// bounded lost-ACK resolution retry and the physical-attempt envelope.
func (r *Relay) DropPutRequests(key string, n int) {
	r.mu.Lock()
	r.dropPutReqs[key] = n
	r.mu.Unlock()
}

// Close shuts the listener down.
func (r *Relay) Close() {
	if r.srv != nil {
		_ = r.srv.Close()
	}
}

func (r *Relay) count(method, key string) {
	r.metrics.add("native_requests_total", 1)
	r.metrics.add("native_requests_"+method, 1)
	if strings.Contains(key, "/admissions/") {
		r.metrics.add("native_requests_admission_scoped", 1)
	}
}

// objectKey extracts the S3 object key from a proxied request path.
func objectKey(req *http.Request) string {
	parts := strings.SplitN(path.Clean(req.URL.Path), "/", 3)
	if len(parts) < 3 {
		return ""
	}
	return parts[2]
}
