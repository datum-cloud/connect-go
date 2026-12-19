// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/credential"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/masque/masquetest"
)

// The tests in this file run a connect.Client with a Connector key against
// masquetest's provider, which verifies key tokens as Datum's provider does.

const (
	keyHost = "gateway.example.com"
	keyVPC  = "tenant/vpc"
)

// keySeed is the seed of the test key: 32 bytes of 0x42.
var keySeed = bytes.Repeat([]byte{0x42}, ed25519.SeedSize)

func keyPublic() ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(keySeed).Public().(ed25519.PublicKey)
}

// newKeySource returns a Connector key source for the test key.
func newKeySource(t *testing.T, propagation time.Duration) *credential.ConnectorKey {
	t.Helper()
	k, err := credential.NewConnectorKey(credential.ConnectorKeyConfig{
		Seed:        keySeed,
		KeyID:       hex.EncodeToString(keyPublic()),
		VPC:         keyVPC,
		Propagation: propagation,
	})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// newKeyProvider starts a provider that serves keyHost and accepts the test
// key for vpc.
func newKeyProvider(t *testing.T, vpc string) *masquetest.Provider {
	t.Helper()
	return masquetest.New(t, masquetest.Options{Host: keyHost, VPC: vpc, AuthorizedKey: keyPublic()})
}

// keyConfig is the provider's configuration for a client in keyVPC.
func keyConfig(p *masquetest.Provider) masque.Config {
	cfg := p.Config()
	cfg.VPC = keyVPC
	return cfg
}

// syncBuffer is a bytes.Buffer safe for the client's concurrent logging.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// startKeyClient runs a client with src against cfg, logging at debug level
// to the returned buffer.
func startKeyClient(t *testing.T, cfg masque.Config, src connect.CredentialSource) (*harness, *syncBuffer) {
	t.Helper()
	logs := &syncBuffer{}
	h := startClient(t, connect.Config{
		MASQUE:     cfg,
		Credential: src,
		Backoff:    connect.Backoff{Initial: 10 * time.Millisecond, Max: 50 * time.Millisecond},
		Logger:     slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	return h, logs
}

// bearer is the bearer token a request carried.
func bearer(r masquetest.Request) string {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return tok
}

// checkNoSecrets covers CRED-14: the client's logs hold neither the seed
// nor any token it sent.
func checkNoSecrets(t *testing.T, logs string, reqs []masquetest.Request) {
	t.Helper()
	if logs == "" {
		t.Fatal("the client logged nothing")
	}
	secrets := []string{hex.EncodeToString(keySeed), base64.StdEncoding.EncodeToString(keySeed), base64.RawURLEncoding.EncodeToString(keySeed), "dck1."}
	for _, r := range reqs {
		secrets = append(secrets, bearer(r))
	}
	for _, s := range secrets {
		if strings.Contains(logs, s) {
			t.Errorf("the client's logs contain a secret %.12q...:\n%s", s, logs)
		}
	}
}

// TestConnectorKeyEndToEnd covers CRED-07 on the wire, on each HTTP version:
// every request carries a dck1 token signed by the key, for the key's VPC
// and the host of the authority, not the endpoint or server name the
// client dials, and every token is new. The client's logs hold no secret.
func TestConnectorKeyEndToEnd(t *testing.T) {
	eachHTTP(t, masquetest.Options{Host: keyHost, VPC: keyVPC, AuthorizedKey: keyPublic()}, func(t *testing.T, p *masquetest.Provider, cfg masque.Config) {
		if strings.HasPrefix(cfg.Endpoint, keyHost) || cfg.ServerName == keyHost {
			t.Fatalf("config %+v: the endpoint and server name must differ from the authority's host", cfg)
		}
		h, logs := startKeyClient(t, cfg, newKeySource(t, 0))
		_, next := h.wait(t, 0, isState(connect.StateUp))
		p.EndSession()
		h.wait(t, next, isState(connect.StateUp))

		reqs := p.Requests()
		if len(reqs) != 2 {
			t.Fatalf("provider got %d requests, want 2", len(reqs))
		}
		for _, r := range reqs {
			c, ok := masquetest.ParseKeyToken(bearer(r), keyPublic())
			if !ok {
				t.Fatalf("request carried %.12q..., not a dck1 token signed by the key", bearer(r))
			}
			if c.Audience != keyHost || c.VPC != keyVPC || c.Key != hex.EncodeToString(keyPublic()) || c.Expires-c.IssuedAt > 300 {
				t.Errorf("token claims %+v, want audience %s, VPC %s and the key", c, keyHost, keyVPC)
			}
		}
		if bearer(reqs[0]) == bearer(reqs[1]) {
			t.Error("two attempts sent the same token")
		}
		checkNoSecrets(t, logs.String(), reqs)
	})
}

// TestConnectorKey401RetriedEndToEnd covers CRED-09 on the wire: a key the
// provider refuses with 401, as one it doesn't know of yet, is retried with a
// new token after 1 and then 2 seconds, without trying another HTTP version,
// until the provider admits it.
func TestConnectorKey401RetriedEndToEnd(t *testing.T) {
	p := newKeyProvider(t, keyVPC)
	p.RefuseKey(http.StatusUnauthorized, time.Now().Add(1500*time.Millisecond))
	h, logs := startKeyClient(t, keyConfig(p), newKeySource(t, 0))
	down, next := h.wait(t, 0, isState(connect.StateDown))
	if !errors.Is(down.Err, connect.ErrCredentialRefused) {
		t.Errorf("down error = %v, want CredentialRefused", down.Err)
	}
	up, _ := h.wait(t, next, isState(connect.StateUp))
	if up.Path.Transport != "h3" || up.Path.Fallback {
		t.Errorf("path = %+v, want HTTP/3", up.Path)
	}

	reqs := p.Requests()
	codes := make([]int, len(reqs))
	for i, r := range reqs {
		codes[i] = r.Status
	}
	if !slices.Equal(codes, []int{401, 401, 200}) {
		t.Fatalf("provider answered %v, want [401 401 200]", codes)
	}
	for i, want := range []time.Duration{time.Second, 2 * time.Second} {
		if got := reqs[i+1].Time.Sub(reqs[i].Time); got < want || got > want+500*time.Millisecond {
			t.Errorf("wait %d = %v, want about %v", i+1, got, want)
		}
	}
	checkNoSecrets(t, logs.String(), reqs)
}

// TestConnectorKey401RevokedEndToEnd covers CRED-10 on the wire for a
// configured deadline: a key still refused with 401 is tried at 1 second and
// once more at the 1.5-second deadline, then revoked.
func TestConnectorKey401RevokedEndToEnd(t *testing.T) {
	p := newKeyProvider(t, keyVPC)
	p.RefuseKey(http.StatusUnauthorized, time.Time{})
	h, _ := startKeyClient(t, keyConfig(p), newKeySource(t, 1500*time.Millisecond))
	ev, _ := h.wait(t, 0, isState(connect.StateRevoked))
	if !errors.Is(ev.Err, connect.ErrRevoked) {
		t.Errorf("revoked error = %v", ev.Err)
	}
	if err := h.endRun(t); !errors.Is(err, connect.ErrRevoked) {
		t.Errorf("Run = %v, want ErrRevoked", err)
	}
	reqs := p.Requests()
	if len(reqs) != 3 {
		t.Fatalf("provider got %d requests, want 3", len(reqs))
	}
	if got := reqs[2].Time.Sub(reqs[0].Time); got < 1500*time.Millisecond || got > 2*time.Second {
		t.Errorf("last attempt %v after the first, want at the 1.5s deadline", got)
	}
}

// TestConnectorKey403RevokesEndToEnd covers CRED-11 on the attempt's session:
// a 403, which the provider sends for a key authorized only for another VPC,
// revokes at once, without another attempt or HTTP version.
func TestConnectorKey403RevokesEndToEnd(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T) *masquetest.Provider{
		"refused": func(t *testing.T) *masquetest.Provider {
			p := newKeyProvider(t, keyVPC)
			p.RefuseKey(http.StatusForbidden, time.Time{})
			return p
		},
		"authorized for another VPC": func(t *testing.T) *masquetest.Provider {
			return newKeyProvider(t, "tenant/other")
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := setup(t)
			h, _ := startKeyClient(t, keyConfig(p), newKeySource(t, 0))
			h.wait(t, 0, isState(connect.StateRevoked))
			if err := h.endRun(t); !errors.Is(err, connect.ErrRevoked) {
				t.Errorf("Run = %v, want ErrRevoked", err)
			}
			if reqs := p.Requests(); len(reqs) != 1 || reqs[0].Status != http.StatusForbidden {
				t.Errorf("provider got %d requests, want one, refused with 403", len(reqs))
			}
		})
	}
}

// TestConnectorKey403OnAMoveRevokesEndToEnd covers CRED-11 on a move's new
// session: a tunnel on HTTP/2 whose move back to HTTP/3 is refused with 403
// ends the run with Revoked, instead of staying on HTTP/2.
func TestConnectorKey403OnAMoveRevokesEndToEnd(t *testing.T) {
	p := newKeyProvider(t, keyVPC)
	p.RefuseHTTP3(http.StatusServiceUnavailable)
	cfg := keyConfig(p)
	cfg.H3Retry = 100 * time.Millisecond
	h, _ := startKeyClient(t, cfg, newKeySource(t, 0))
	_, next := h.wait(t, 0, isState(connect.StateFallback))

	p.RefuseKey(http.StatusForbidden, time.Time{})
	p.RefuseHTTP3(0)
	h.wait(t, next, isState(connect.StateRevoked))
	if err := h.endRun(t); !errors.Is(err, connect.ErrRevoked) {
		t.Errorf("Run = %v, want ErrRevoked", err)
	}
	reqs := p.Requests()
	last := reqs[len(reqs)-1]
	if last.HTTP != "h3" || last.Status != http.StatusForbidden {
		t.Errorf("last request %s answered %d, want the move's HTTP/3 request refused with 403", last.HTTP, last.Status)
	}
}

// TestConnectorKeyRejectsAnIPAuthority covers CRED-08's authority clause:
// the provider's own address can't be the authority of a Connector key.
func TestConnectorKeyRejectsAnIPAuthority(t *testing.T) {
	p := masquetest.New(t, masquetest.Options{VPC: keyVPC})
	_, err := connect.New(connect.Config{MASQUE: p.Config(), Credential: newKeySource(t, 0)})
	if !errors.Is(err, connect.ErrInvalidConfig) {
		t.Errorf("New with authority %s = %v, want ErrInvalidConfig", p.Authority(), err)
	}
}
