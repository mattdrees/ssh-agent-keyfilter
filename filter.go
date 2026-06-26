package main

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// allowFunc reports whether a key may pass through the filter.
type allowFunc func(*agent.Key) bool

// makeAllow builds an allow predicate from a list of rules. A key is permitted
// if any rule either equals its SHA256 fingerprint ("SHA256:...") or appears as
// a substring of its comment.
func makeAllow(rules []string) allowFunc {
	return func(k *agent.Key) bool {
		fp := ssh.FingerprintSHA256(k)
		for _, r := range rules {
			if r == fp {
				return true
			}
			if k.Comment != "" && strings.Contains(k.Comment, r) {
				return true
			}
		}
		return false
	}
}

var errReadOnly = errors.New("ssh-agent-keyfilter: agent is read-only")

// filteringAgent wraps an upstream agent and exposes only the keys permitted by
// allow. It is deliberately read-only: mutating operations are refused so a
// downstream client can never add, remove, or lock keys in the real agent, and
// Signers is refused so that all signing is forced through Sign, where the
// allow-list is enforced.
type filteringAgent struct {
	upstream agent.ExtendedAgent
	allow    allowFunc
	logf     func(string, ...any)
}

func newFilteringAgent(upstream agent.ExtendedAgent, allow allowFunc, logf func(string, ...any)) *filteringAgent {
	return &filteringAgent{upstream: upstream, allow: allow, logf: logf}
}

// compile-time check that we implement the full agent surface.
var _ agent.ExtendedAgent = (*filteringAgent)(nil)

func (f *filteringAgent) List() ([]*agent.Key, error) {
	keys, err := f.upstream.List()
	if err != nil {
		return nil, err
	}
	var allowed []*agent.Key
	for _, k := range keys {
		if f.allow(k) {
			allowed = append(allowed, k)
		}
	}
	return allowed, nil
}

// keyAllowed resolves the requested public key against the upstream key list
// (so the comment is available to allow rules) and reports whether it passes.
func (f *filteringAgent) keyAllowed(pub ssh.PublicKey) (bool, error) {
	blob := pub.Marshal()
	keys, err := f.upstream.List()
	if err != nil {
		return false, err
	}
	for _, k := range keys {
		if bytes.Equal(k.Marshal(), blob) {
			return f.allow(k), nil
		}
	}
	return false, nil
}

func (f *filteringAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return f.SignWithFlags(key, data, 0)
}

func (f *filteringAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	ok, err := f.keyAllowed(key)
	if err != nil {
		return nil, err
	}
	if !ok {
		// Always log denials: this is the audit trail.
		log.Printf("ssh-agent-keyfilter: DENIED sign request for %s", ssh.FingerprintSHA256(key))
		return nil, fmt.Errorf("ssh-agent-keyfilter: key %s is not permitted", ssh.FingerprintSHA256(key))
	}
	f.logf("ssh-agent-keyfilter: signing with %s", ssh.FingerprintSHA256(key))
	return f.upstream.SignWithFlags(key, data, flags)
}

func (f *filteringAgent) Signers() ([]ssh.Signer, error) { return nil, errReadOnly }
func (f *filteringAgent) Add(agent.AddedKey) error       { return errReadOnly }
func (f *filteringAgent) Remove(ssh.PublicKey) error     { return errReadOnly }
func (f *filteringAgent) RemoveAll() error               { return errReadOnly }
func (f *filteringAgent) Lock([]byte) error              { return errReadOnly }
func (f *filteringAgent) Unlock([]byte) error            { return errReadOnly }
func (f *filteringAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}
