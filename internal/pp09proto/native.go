//go:build pp09proto

package pp09proto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// Environment carries the runner-provided identities of the disposable lab.
// Every field is supplied by scripts/pp09-prototype/run-inner.sh; the package
// never starts the shared native server or PostgreSQL itself.
type Environment struct {
	// Guard must be "disposable-loopback"; the tests refuse to run otherwise.
	Guard string
	// PGAdminURL is the admin URL of the disposable PostgreSQL instance
	// (postgres database, superuser-equivalent for database creation only).
	PGAdminURL string
	// WeedEndpoint is the real pinned native server endpoint (no relay).
	WeedEndpoint string
	// Native credentials: runtime (protocol writer, bucket-default
	// retention), records (fixture administrator: unconditional writes,
	// retention mutation, deletion), admin (bucket provisioning only).
	RTAccess, RTSecret   string
	RCAccess, RCSecret   string
	ADMAccess, ADMSecret string
	Bucket               string
	// OutRoot is the private per-run output directory hosting the journal,
	// receiver, incident and metrics directories (each test a subdirectory).
	OutRoot string
	// WeedBin is the absolute path of the pinned native executable, used
	// only by the dedicated rollback lab to start a private instance.
	WeedBin string
}

func env() Environment {
	return Environment{
		Guard:        os.Getenv("PP09_PROTO"),
		PGAdminURL:   os.Getenv("PP09_PROTO_PG_URL"),
		WeedEndpoint: os.Getenv("PP09_PROTO_WEED_ENDPOINT"),
		RTAccess:     os.Getenv("PP09_PROTO_RT_ACCESS"),
		RTSecret:     os.Getenv("PP09_PROTO_RT_SECRET"),
		RCAccess:     os.Getenv("PP09_PROTO_RC_ACCESS"),
		RCSecret:     os.Getenv("PP09_PROTO_RC_SECRET"),
		ADMAccess:    os.Getenv("PP09_PROTO_ADM_ACCESS"),
		ADMSecret:    os.Getenv("PP09_PROTO_ADM_SECRET"),
		Bucket:       os.Getenv("PP09_PROTO_BUCKET"),
		OutRoot:      os.Getenv("PP09_PROTO_OUT"),
		WeedBin:      os.Getenv("PP09_PROTO_WEED_BIN"),
	}
}

// errGuard is returned when the package is executed outside the runner.
var errGuard = errors.New("pp09proto: run only with the disposable runner in scripts/pp09-prototype")

// parseEndpoint validates a loopback http endpoint URL.
func parseEndpoint(ep string) (*url.URL, error) {
	u, err := url.Parse(ep)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return nil, fmt.Errorf("pp09proto: invalid endpoint %q", ep)
	}
	return u, nil
}

// Signer is the isolated synthetic evidence-signing authority: a fresh
// ed25519 key per run, persisted only in the private run directory, never
// shared with the ledger, journal, native or receiver administrators.
type Signer struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// NewSigner creates a fresh signer and records its public key at path.
func NewSigner(dir string) (*Signer, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Signer{priv: priv, pub: pub}
	return s, os.WriteFile(filepath.Join(dir, "signing-public.key"), []byte(hex.EncodeToString(pub)), 0o600)
}

// marker is the signed coordinate envelope staged with every object.
type marker struct {
	Deployment  string    `json:"deployment"`
	Tenant      string    `json:"tenant"`
	Turn        string    `json:"turn"`
	Slot        string    `json:"slot"`
	OpID        string    `json:"op_id"`
	RequestID   string    `json:"request_id"`
	Payload     string    `json:"payload_sha256"`
	Predecessor string    `json:"predecessor"` // digest of prior head marker, "" for first
	Sequence    int64     `json:"sequence"`
	Fixture     bool      `json:"fixture"`
	Timestamp   time.Time `json:"timestamp"`
}

// signMarker returns the canonical signed marker bytes for payload.
func (s *Signer) signMarker(m marker, payload []byte) []byte {
	m.Payload = hex.EncodeToString(sha256Sum(payload))
	body, _ := json.Marshal(m)
	sig := ed25519.Sign(s.priv, body)
	envelope := struct {
		Marker    marker `json:"marker"`
		Signature string `json:"signature"`
	}{m, hex.EncodeToString(sig)}
	b, _ := json.Marshal(envelope)
	return b
}

// verifyMarker checks a staged envelope's signature, coordinates, binding
// and payload digest (the hex digest the admission committed to) and
// returns the inner marker.
func (s *Signer) verifyMarker(data []byte, deployment, tenant, turn, slot, opID string, sequence int64, predecessor, payloadDigest string) (marker, error) {
	var envelope struct {
		Marker    marker `json:"marker"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return marker{}, fmt.Errorf("pp09proto: marker unparseable: %w", err)
	}
	body, _ := json.Marshal(envelope.Marker)
	sig, err := hex.DecodeString(envelope.Signature)
	if err != nil || !ed25519.Verify(s.pub, body, sig) {
		return marker{}, errors.New("pp09proto: marker signature invalid")
	}
	m := envelope.Marker
	if m.Deployment != deployment || m.Tenant != tenant || m.Turn != turn || m.Slot != slot {
		return marker{}, errors.New("pp09proto: marker coordinates mismatch")
	}
	if m.OpID != opID || m.Sequence != sequence || m.Predecessor != predecessor {
		return marker{}, errors.New("pp09proto: marker binding mismatch")
	}
	if m.Payload != payloadDigest {
		return marker{}, errors.New("pp09proto: marker payload digest mismatch")
	}
	return m, nil
}

func sha256Sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// Native is the native evidence authority: the production s3transport client
// against the pinned backend, behind a counting fault-injecting relay with
// real storage behind it. The relay only drops responses or fails specific
// exact-version reads; it never fabricates native state.
type Native struct {
	rt, rc  *s3transport.Client
	rcRaw   *s3.Client
	admRaw  *s3.Client
	relay   *Relay
	signer  *Signer
	bucket  string
	metrics *Metrics
}

// NewNative builds the relay and the runtime/records transport clients.
func NewNative(e Environment, m *Metrics, signer *Signer) (*Native, error) {
	target, err := parseEndpoint(e.WeedEndpoint)
	if err != nil {
		return nil, err
	}
	relay, err := newRelay(target, m)
	if err != nil {
		return nil, err
	}
	rt, err := s3transport.New(s3transport.Config{Endpoint: relay.URL(), Region: "us-east-1", Bucket: e.Bucket, AccessKeyID: e.RTAccess, SecretAccessKey: e.RTSecret, UseBucketDefault: true})
	if err != nil {
		return nil, err
	}
	rc, err := s3transport.New(s3transport.Config{Endpoint: relay.URL(), Region: "us-east-1", Bucket: e.Bucket, AccessKeyID: e.RCAccess, SecretAccessKey: e.RCSecret, UseBucketDefault: false})
	if err != nil {
		return nil, err
	}
	rcRaw := rawClient(relay.URL(), e.RCAccess, e.RCSecret)
	admRaw := rawClient(relay.URL(), e.ADMAccess, e.ADMSecret)
	return &Native{rt: rt, rc: rc, rcRaw: rcRaw, admRaw: admRaw, relay: relay, signer: signer, bucket: e.Bucket, metrics: m}, nil
}

// rawClient builds an AWS SDK client through the relay for fixture
// administration (the same pattern as the merged pp09-revision receipts:
// raw SDK requests exercise administrator operations, not ordinary runtime
// privileges).
func rawClient(endpoint, access, secret string) *s3.Client {
	cfg := aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider(access, secret, ""), HTTPClient: &http.Client{Transport: &http.Transport{}}, Retryer: func() aws.Retryer { return aws.NopRetryer{} }}
	return s3.NewFromConfig(cfg, func(o *s3.Options) { o.BaseEndpoint = aws.String(endpoint); o.UsePathStyle = true })
}

// ProvisionBucket creates a versioned Object Lock bucket with default
// COMPLIANCE retention of one day through the admin credential (same
// contract as the repository pin).
func (n *Native) ProvisionBucket(ctx context.Context, bucket string) error {
	if _, err := n.admRaw.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(bucket), ObjectLockEnabledForBucket: aws.Bool(true)}); err != nil {
		var ae smithy.APIError
		if !errors.As(err, &ae) || ae.ErrorCode() != "BucketAlreadyExists" {
			return fmt.Errorf("create bucket: %w", err)
		}
	}
	if _, err := n.admRaw.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{Bucket: aws.String(bucket), ObjectLockConfiguration: &types.ObjectLockConfiguration{
		ObjectLockEnabled: types.ObjectLockEnabledEnabled,
		Rule:              &types.ObjectLockRule{DefaultRetention: &types.DefaultRetention{Mode: types.ObjectLockRetentionModeCompliance, Days: aws.Int32(1)}}}}); err != nil {
		return fmt.Errorf("object lock config: %w", err)
	}
	return nil
}

// PutUnconditional performs a fixture-administration write through the
// records credential with NO conditional-create guard: the documented
// bypass path for orphan/alias fixtures. It never creates logical
// membership (the ledger is the only membership authority).
func (n *Native) PutUnconditional(ctx context.Context, key string, data []byte) (string, error) {
	digest := sha256.Sum256(data)
	out, err := n.rcRaw.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(n.bucket), Key: aws.String(key), Body: bytes.NewReader(data),
		ContentLength: aws.Int64(int64(len(data))), ChecksumSHA256: aws.String(base64.StdEncoding.EncodeToString(digest[:]))})
	if err != nil {
		return "", fmt.Errorf("unconditional fixture write: %w", err)
	}
	if out.VersionId == nil {
		return "", errors.New("unconditional fixture write: no version id")
	}
	return *out.VersionId, nil
}

// Close releases the relay listener.
func (n *Native) Close() { n.relay.Close() }

// Key is the deterministic v2 admission coordinate.
func Key(deployment, tenant, turn, slot string) string {
	return fmt.Sprintf("v2/%s/%s/turns/%s/admissions/%s", deployment, tenant, turn, slot)
}

// TurnPrefix is the complete exact turn coordinate range.
func TurnPrefix(deployment, tenant, turn string) string {
	return fmt.Sprintf("v2/%s/%s/turns/%s/admissions/", deployment, tenant, turn)
}

// TenantPrefix is the tenant's v2 namespace root (listing scope).
func TenantPrefix(deployment, tenant string) string {
	return fmt.Sprintf("v2/%s/%s/turns/", deployment, tenant)
}
