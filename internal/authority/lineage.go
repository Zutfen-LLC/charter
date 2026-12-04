// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// LineageKey is the serving-lineage identity of §7.7: an ed25519 key held in
// process custody outside both stores. Only its public digest is ever
// registered on the AC; a proof presents the key and the AC verifies that
// the presented key matches the registered digest. The file is 0600 under
// restricted custody (D-14).
type LineageKey struct {
	Private   ed25519.PrivateKey
	Public    ed25519.PublicKey
	BootNonce [16]byte
}

// GenerateLineageKey mints a fresh lineage identity.
func GenerateLineageKey() (*LineageKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	k := &LineageKey{Private: priv, Public: pub}
	if _, err := rand.Read(k.BootNonce[:]); err != nil {
		return nil, err
	}
	return k, nil
}

// Digest is the public identity registered on the AC: H(pubkey, boot nonce).
func (k *LineageKey) Digest() Digest {
	return hash([]byte("pp10-lineage-v1"), k.Public, k.BootNonce[:])
}

// Save persists the lineage key with 0600 custody. An existing file is
// reusable only if it is already an owned, regular, single-link 0600 file;
// stale loose files and symlink redirections are refused rather than followed.
func (k *LineageKey) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	body := append(append([]byte{}, k.Private...), k.BootNonce[:]...)
	before, statErr := os.Lstat(path)
	flags := syscall.O_WRONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
	if statErr == nil {
		if !before.Mode().IsRegular() || before.Mode().Perm() != 0o600 {
			return errors.New("authority: existing lineage key is not a regular 0600 file")
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	} else {
		flags |= syscall.O_CREAT | syscall.O_EXCL
	}
	fd, err := syscall.Open(path, flags, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close() //nolint:errcheck
	if before == nil {
		if err := f.Chmod(0o600); err != nil {
			return err
		}
	}
	if err := verifyLineageFile(f, before != nil); err != nil {
		return err
	}
	if before != nil {
		after, err := f.Stat()
		if err != nil {
			return err
		}
		if !os.SameFile(before, after) {
			return errors.New("authority: lineage key changed during open")
		}
	}
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}
	if n, err := f.Write(body); err != nil {
		return err
	} else if n != len(body) {
		return errors.New("authority: short lineage key write")
	}
	return f.Sync()
}

// LoadLineageKey reads only an owned, regular, single-link 0600 file and never
// follows a symlink. This prevents restart from silently importing a key from
// a copied/redirected store or exposing a loose existing credential.
func LoadLineageKey(path string) (*LineageKey, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close() //nolint:errcheck
	if err := verifyLineageFile(f, true); err != nil {
		return nil, err
	}
	body, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	if len(body) != ed25519.PrivateKeySize+16 {
		return nil, errors.New("authority: lineage key file malformed")
	}
	priv := ed25519.PrivateKey(body[:ed25519.PrivateKeySize])
	k := &LineageKey{Private: priv, Public: priv.Public().(ed25519.PublicKey)}
	copy(k.BootNonce[:], body[ed25519.PrivateKeySize:])
	return k, nil
}

func verifyLineageFile(f *os.File, mustExist bool) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return errors.New("authority: lineage key must be a regular 0600 file")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return errors.New("authority: lineage key ownership or link count invalid")
	}
	if mustExist && info.Size() != int64(ed25519.PrivateKeySize+16) {
		return errors.New("authority: lineage key file malformed")
	}
	return nil
}

// LineageProof proves possession of a lineage key for one request (C7).
// Nonces must be strictly increasing per lineage so a captured proof cannot
// be replayed against the AC.
type LineageProof struct {
	PublicKey string   `json:"public_key"` // ed25519 public key, hex
	BootNonce [16]byte `json:"boot_nonce"`
	Nonce     uint64   `json:"nonce"`
	Sig       []byte   `json:"sig"` // ed25519 over the proof frame
}

type proofFrame struct {
	Domain     string `json:"domain"`
	Deployment string `json:"deployment"`
	Tenant     string `json:"tenant"`
	Op         string `json:"op"`
	Request    Digest `json:"request"`
	Lineage    Digest `json:"lineage"`
	Nonce      uint64 `json:"nonce"`
}

func (p *LineageProof) frame(deployment, tenant, op string, request Digest) []byte {
	encoded, _ := json.Marshal(proofFrame{
		Domain: "pp10-ac-proof-v1", Deployment: deployment, Tenant: tenant, Op: op,
		Lineage: p.Lineage(), Nonce: p.Nonce, Request: request,
	})
	return encoded
}

// Lineage derives the presented lineage identity digest.
func (p *LineageProof) Lineage() Digest {
	raw, err := hex.DecodeString(p.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return Digest{}
	}
	return hash([]byte("pp10-lineage-v1"), ed25519.PublicKey(raw), p.BootNonce[:])
}

// SignLineageProof signs the (deployment, tenant, op, request, nonce)
// frame. The request digest binds the proof to the exact mutation being
// submitted: a captured proof cannot be substituted into a different
// request for the same tenant.
func SignLineageProof(k *LineageKey, deployment, tenant, op string, request Digest, nonce uint64) LineageProof {
	p := LineageProof{PublicKey: hex.EncodeToString(k.Public), BootNonce: k.BootNonce, Nonce: nonce}
	p.Sig = ed25519.Sign(k.Private, p.frame(deployment, tenant, op, request))
	return p
}

// verify checks the proof: the presented key must hash to the lineage
// digest in the frame, and the signature must verify under that key.
func (p *LineageProof) verify(deployment, tenant, op string, request Digest) bool {
	raw, err := hex.DecodeString(p.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize || len(p.Sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(raw), p.frame(deployment, tenant, op, request), p.Sig)
}

// OperatorKey is the guarded operator channel credential (D-8): a distinct
// authenticated principal, separate from serving, restore and AC
// credentials. Its public key is pinned at genesis.
type OperatorKey struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
}

// GenerateOperatorKey mints the guarded recovery principal.
func GenerateOperatorKey() (*OperatorKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &OperatorKey{Private: priv, Public: pub}, nil
}

// OperatorProof authenticates one guarded-channel request.
type OperatorProof struct {
	Nonce uint64 `json:"nonce"`
	Sig   []byte `json:"sig"`
}

type operatorFrame struct {
	Domain     string `json:"domain"`
	Deployment string `json:"deployment"`
	Tenant     string `json:"tenant"`
	Op         string `json:"op"`
	Request    Digest `json:"request"`
	Nonce      uint64 `json:"nonce"`
}

func (p *OperatorProof) frame(deployment, tenant, op string, request Digest) []byte {
	encoded, _ := json.Marshal(operatorFrame{
		Domain: "pp10-ac-operator-v1", Deployment: deployment, Tenant: tenant, Op: op, Nonce: p.Nonce, Request: request,
	})
	return encoded
}

// Sign produces the guarded-channel proof for one request, binding the
// request digest like the lineage proof.
func (k *OperatorKey) Sign(deployment, tenant, op string, request Digest, nonce uint64) OperatorProof {
	p := OperatorProof{Nonce: nonce}
	p.Sig = ed25519.Sign(k.Private, p.frame(deployment, tenant, op, request))
	return p
}

func (p *OperatorProof) verify(pub ed25519.PublicKey, deployment, tenant, op string, request Digest) bool {
	if pub == nil || len(p.Sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, p.frame(deployment, tenant, op, request), p.Sig)
}

// ParseKey decodes a hex ed25519 public key.
func ParseKey(s string) (ed25519.PublicKey, error) {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("authority: malformed ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}
