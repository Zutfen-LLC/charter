//go:build pp09revision

package s3transport_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	tr "github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
)

func TestPP09RevisionNative(t *testing.T) {
	if os.Getenv("PP09_REVISION_NATIVE") != "disposable-loopback" {
		t.Fatal("run only with the disposable runner in scripts/pp09-revision")
	}
	const endpoint = "http://127.0.0.1:7481"
	const bucket = "charter-pp09-protected"
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	newTransport := func(ep string) *tr.Client {
		c, err := tr.New(tr.Config{Endpoint: ep, Region: "us-east-1", Bucket: bucket, AccessKeyID: os.Getenv("PP09_REVIS_RT_ACCESS"), SecretAccessKey: os.Getenv("PP09_REVIS_RT_SECRET"), UseBucketDefault: true})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := newTransport(endpoint)
	if err := c.Check(ctx); err != nil {
		t.Fatal(err)
	}
	cl := s3.NewFromConfig(aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider(os.Getenv("PP04_S3_ADM_ACCESS"), os.Getenv("PP04_S3_ADM_SECRET"), ""), HTTPClient: &http.Client{Transport: &http.Transport{}}, Retryer: func() aws.Retryer { return aws.NopRetryer{} }}, func(o *s3.Options) { o.BaseEndpoint = aws.String(endpoint); o.UsePathStyle = true })
	emit := func(row map[string]any) {
		b, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println(string(b))
	}
	const root = "charter/synthetic/tenant/admissions"
	refs := func(prefix string) []tr.Ref {
		r, err := c.Versions(ctx, prefix)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	until := time.Now().Add(time.Hour)
	if len(refs(root)) != 0 {
		t.Fatal("not a fresh namespace")
	}

	for trial := 0; trial < 3; trial++ {
		key := fmt.Sprintf("%s/race-%d", root, trial)
		type result struct {
			id    string
			value []byte
			err   error
		}
		results := make(chan result, 8)
		start := make(chan struct{})
		var w sync.WaitGroup
		for i := 0; i < cap(results); i++ {
			value := []byte(fmt.Sprintf("synthetic-%d", i))
			// Wait until every writer is at the barrier before releasing it.
			w.Add(1)
			go func() {
				w.Done()
				<-start
				id, err := c.Create(ctx, key, value, until)
				results <- result{id, value, err}
			}()
		}
		w.Wait()
		close(start)
		var wins, refusals, other int
		var winner result
		for i := 0; i < cap(results); i++ {
			r := <-results
			switch {
			case r.err == nil:
				wins++
				winner = r
			case strings.Contains(r.err.Error(), "conflict"):
				refusals++
			default:
				other++
			}
		}
		r := refs(key)
		exact := false
		if wins == 1 && len(r) == 1 && !r[0].DeleteMarker && r[0].VersionID == winner.id {
			v, err := c.Read(ctx, key, winner.id)
			exact = err == nil && v.Mode == "COMPLIANCE" && v.Until.After(until) && bytes.Equal(v.Data, winner.value)
		}
		emit(map[string]any{"case": "conditional-create", "trial": trial, "writers": cap(results), "wins": wins, "conflicts": refusals, "other": other, "exact_refs": len(r), "exact_bytes_and_lock": exact})
		if wins != 1 || refusals != 7 || !exact {
			t.Error("native single-winner semantics not established")
		}
	}

	// The pinned server commits the PUT; the relay drops only its response.
	// No fake storage, synthetic bytes only. The signed Host header is forwarded unchanged.
	key := root + "/ack"
	target, _ := url.Parse(endpoint)
	proxy := httputil.NewSingleHostReverseProxy(target)
	up := make(chan int, 2)
	proxy.Transport = &http.Transport{}
	proxy.ModifyResponse = func(r *http.Response) error {
		if r.Request.Method == http.MethodPut {
			up <- r.StatusCode
			return errors.New("drop synthetic PUT response")
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		h, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = h.Close()
		}
	}
	front := httptest.NewServer(proxy)
	t.Cleanup(front.Close)
	val := []byte("synthetic ambiguous publication")
	id, err := newTransport(front.URL).Create(ctx, key, val, until)
	var ambiguous *tr.AmbiguousError
	isAmbiguous := errors.As(err, &ambiguous) && id == ""
	var upstream int
	select {
	case upstream = <-up:
	default:
	}
	r := refs(key)
	exact := false
	if len(r) == 1 && r[0].Key == key && !r[0].DeleteMarker {
		v, e := c.Read(ctx, key, r[0].VersionID)
		exact = e == nil && bytes.Equal(v.Data, val) && v.Until.After(until)
	}
	emit(map[string]any{"case": "lost-ack", "upstream_http": upstream, "ambiguous_create": isAmbiguous, "exact_refs": len(r), "exact_bytes_and_lock": exact})
	if upstream != 200 || !isAmbiguous || !exact {
		t.Error("lost-ack reconciliation not established")
	}

	key = root + "/delete-marker"
	orig, err := c.Create(ctx, key, []byte("old"), until)
	if err != nil {
		t.Fatal(err)
	}
	rem, err := cl.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String(key), VersionId: aws.String(orig)})
	_ = rem
	var apiErr smithy.APIError
	noExactDelete := errors.As(err, &apiErr) && apiErr.ErrorCode() == "AccessDenied"
	dm, err := cl.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
	if err != nil {
		t.Fatal("unqualified native delete-marker operation:", err)
	}
	newID, err := c.Create(ctx, key, []byte("new"), until)
	newCreated := err == nil && newID != "" && newID != orig
	r = refs(key)
	listedOld, listedNew, markers := false, false, 0
	for _, x := range r {
		if x.Key != key {
			t.Fatal("unexpected foreign key")
		}
		if x.DeleteMarker {
			markers++
		} else {
			listedOld = listedOld || x.VersionID == orig
			listedNew = listedNew || x.VersionID == newID
		}
	}
	old, e := c.Read(ctx, key, orig)
	emit(map[string]any{"case": "versioned-delete-marker", "protected_exact_delete_denied": noExactDelete, "delete_marker_ack": aws.ToBool(dm.DeleteMarker), "conditional_recreate": newCreated, "old_exact_readable": e == nil && string(old.Data) == "old", "both_versions_listed": listedOld && listedNew, "markers": markers})
	if !noExactDelete || markers != 1 || !listedOld || e != nil || string(old.Data) != "old" {
		t.Error("Object Lock/version observations incomplete")
	}

	if _, err = c.Create(ctx, root, []byte("malformed namespace root"), until); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Create(ctx, root+"X", []byte("sibling"), until); err != nil {
		t.Fatal(err)
	}
	full, narrow, nativePages := refs(root), refs(root+"/"), 0
	seen := map[[2]string]bool{}
	p := s3.NewListObjectVersionsPaginator(cl, &s3.ListObjectVersionsInput{Bucket: aws.String(bucket), Prefix: aws.String(root), MaxKeys: aws.Int32(1)})
	for p.HasMorePages() && nativePages < 32 {
		v, err := p.NextPage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		nativePages++
		for _, x := range v.Versions {
			k := [2]string{aws.ToString(x.Key), aws.ToString(x.VersionId)}
			if seen[k] {
				t.Error("repeated version")
			}
			seen[k] = true
		}
		for _, x := range v.DeleteMarkers {
			k := [2]string{aws.ToString(x.Key), aws.ToString(x.VersionId)}
			if seen[k] {
				t.Error("repeated marker")
			}
			seen[k] = true
		}
	}
	same := len(seen) == len(full) && !p.HasMorePages()
	for _, x := range full {
		same = same && seen[[2]string{x.Key, x.VersionID}]
	}
	has := func(rs []tr.Ref, k string) bool {
		for _, x := range rs {
			if x.Key == k {
				return true
			}
		}
		return false
	}
	emit(map[string]any{"case": "quiescent-list", "pages_max_keys_1": nativePages, "versions_and_markers": len(full), "page_union_equals_transport": same, "exact_root_in_broad": has(full, root), "exact_root_in_slash": has(narrow, root), "sibling_in_broad": has(full, root+"X")})
	if !same || !has(full, root) || has(narrow, root) || !has(full, root+"X") {
		t.Error("quiescent listing observation failed")
	}

	// An immutable signed publication is not the active root or evidence of a closed set.
	sealed := "charter/synthetic-v1/tenant/admissions"
	putAdmin := func(k string, body []byte) string {
		v, e := cl.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(k), Body: bytes.NewReader(body), IfNoneMatch: aws.String("*")})
		if e != nil || aws.ToString(v.VersionId) == "" {
			t.Fatal("synthetic admin seed failed", e)
		}
		return *v.VersionId
	}
	type signed struct {
		Payload   string
		Signature []byte
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(payload string) []byte {
		blob, e := json.Marshal(signed{payload, ed25519.Sign(priv, []byte(payload))})
		if e != nil {
			t.Fatal(e)
		}
		return blob
	}
	putAdmin(sealed+"/single", []byte("fixture, not v1 evidence"))
	sealKey := "charter/synthetic/catalogs/1"
	sealID, err := c.Create(ctx, sealKey, sign("generation=1;count=1"), until)
	if err != nil {
		t.Fatal(err)
	}
	validate := func(k, v string) bool {
		obj, e := c.Read(ctx, k, v)
		if e != nil {
			return false
		}
		var msg signed
		return json.Unmarshal(obj.Data, &msg) == nil && ed25519.Verify(pub, []byte(msg.Payload), msg.Signature)
	}
	_, putErr := c.Create(ctx, sealed, []byte("malformed"), until)
	denied := putErr != nil && strings.Contains(putErr.Error(), "denied")
	pre := refs(sealed)
	putAdmin(sealed, []byte("malformed, privileged synthetic addition"))
	post := refs(sealed)
	sealedSignatureValid := validate(sealKey, sealID)
	// Test fixture has an independently supplied expected census, not a production freshness witness.
	detectedByCensus := len(pre) == 1 && len(post) == 2 && !has(pre, sealed) && has(post, sealed)
	emit(map[string]any{"case": "closure-negative", "runtime_put_denied": denied, "privileged_addition_detected_by_rescan": detectedByCensus, "old_signature_still_valid": sealedSignatureValid})
	if !denied || !sealedSignatureValid || !detectedByCensus {
		t.Error("sealed namespace counterexample incomplete")
	}
}
