package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func newAgentKey(t *testing.T, comment string) *agent.Key {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("new public key: %v", err)
	}
	return &agent.Key{Format: sshPub.Type(), Blob: sshPub.Marshal(), Comment: comment}
}

// fakeUpstream is a minimal ExtendedAgent that records the keys it was asked to
// sign with, so tests can assert that denied requests never reach it.
type fakeUpstream struct {
	keys   []*agent.Key
	signed []string
}

func (f *fakeUpstream) List() ([]*agent.Key, error) { return f.keys, nil }
func (f *fakeUpstream) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return f.SignWithFlags(key, data, 0)
}
func (f *fakeUpstream) SignWithFlags(key ssh.PublicKey, data []byte, _ agent.SignatureFlags) (*ssh.Signature, error) {
	f.signed = append(f.signed, ssh.FingerprintSHA256(key))
	return &ssh.Signature{Format: key.Type(), Blob: []byte("sig")}, nil
}
func (f *fakeUpstream) Add(agent.AddedKey) error       { return nil }
func (f *fakeUpstream) Remove(ssh.PublicKey) error     { return nil }
func (f *fakeUpstream) RemoveAll() error               { return nil }
func (f *fakeUpstream) Lock([]byte) error              { return nil }
func (f *fakeUpstream) Unlock([]byte) error            { return nil }
func (f *fakeUpstream) Signers() ([]ssh.Signer, error) { return nil, nil }
func (f *fakeUpstream) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

func TestMakeAllowByComment(t *testing.T) {
	k := newAgentKey(t, "claude-git-notify-2026@secretive")
	if !makeAllow([]string{"claude"})(k) {
		t.Error("expected comment substring match to allow")
	}
	if makeAllow([]string{"git-authenticated"})(k) {
		t.Error("expected non-matching comment to deny")
	}
}

func TestMakeAllowByFingerprint(t *testing.T) {
	k := newAgentKey(t, "no-helpful-comment")
	fp := ssh.FingerprintSHA256(k)
	if !makeAllow([]string{fp})(k) {
		t.Error("expected exact fingerprint match to allow")
	}
	if makeAllow([]string{"SHA256:bogus"})(k) {
		t.Error("expected wrong fingerprint to deny")
	}
}

func TestListFilters(t *testing.T) {
	allowed := newAgentKey(t, "claude-key")
	denied := newAgentKey(t, "personal-key")
	up := &fakeUpstream{keys: []*agent.Key{allowed, denied}}
	f := newFilteringAgent(up, makeAllow([]string{"claude"}), func(string, ...any) {})

	got, err := f.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 1 || got[0].Comment != "claude-key" {
		t.Fatalf("expected only the claude key, got %d key(s)", len(got))
	}
}

func TestSignDeniedNeverReachesUpstream(t *testing.T) {
	allowed := newAgentKey(t, "claude-key")
	denied := newAgentKey(t, "personal-key")
	up := &fakeUpstream{keys: []*agent.Key{allowed, denied}}
	f := newFilteringAgent(up, makeAllow([]string{"claude"}), func(string, ...any) {})

	if _, err := f.Sign(denied, []byte("data")); err == nil {
		t.Error("expected sign with denied key to fail")
	}
	if len(up.signed) != 0 {
		t.Errorf("denied sign request reached upstream: %v", up.signed)
	}
}

func TestSignAllowedReachesUpstream(t *testing.T) {
	allowed := newAgentKey(t, "claude-key")
	up := &fakeUpstream{keys: []*agent.Key{allowed}}
	f := newFilteringAgent(up, makeAllow([]string{"claude"}), func(string, ...any) {})

	if _, err := f.Sign(allowed, []byte("data")); err != nil {
		t.Fatalf("expected sign with allowed key to succeed: %v", err)
	}
	if len(up.signed) != 1 || up.signed[0] != ssh.FingerprintSHA256(allowed) {
		t.Errorf("expected upstream to sign with the allowed key, got %v", up.signed)
	}
}

func TestMutationsRefused(t *testing.T) {
	f := newFilteringAgent(&fakeUpstream{}, makeAllow([]string{"x"}), func(string, ...any) {})
	if err := f.RemoveAll(); err == nil {
		t.Error("expected RemoveAll to be refused")
	}
	if err := f.Lock([]byte("p")); err == nil {
		t.Error("expected Lock to be refused")
	}
	if _, err := f.Signers(); err == nil {
		t.Error("expected Signers to be refused")
	}
}
