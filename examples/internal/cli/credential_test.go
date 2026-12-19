// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.datum.net/connect-go"
)

// testSeed is a synthetic Connector key seed: the bytes 0 to 31.
var testSeed = func() []byte {
	b := make([]byte, ed25519.SeedSize)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}()

// testVPC is a synthetic VPC selector.
const testVPC = "tenant/vpc"

// credEnv is the grant variable the tests use, so a MASQUE_CREDENTIAL in
// the test's environment can't change their outcome.
const credEnv = "CLI_TEST_CREDENTIAL"

func writeFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func pkcs8PEM(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestDecodeSeed(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hexSeed := hex.EncodeToString(testSeed)
	for _, tc := range []struct {
		name    string
		in      []byte
		wantErr bool
	}{
		{"hex", []byte(hexSeed), false},
		{"hex with newline", []byte(hexSeed + "\n"), false},
		{"uppercase hex", []byte(strings.ToUpper(hexSeed)), false},
		{"PKCS #8 PEM", pkcs8PEM(t, ed25519.NewKeyFromSeed(testSeed)), false},
		{"short hex", []byte(hexSeed[:62]), true},
		{"bad hex digit", []byte("zz" + hexSeed[2:]), true},
		{"raw bytes", testSeed, true},
		{"empty", nil, true},
		{"ECDSA PEM", pkcs8PEM(t, ec), true},
		{"wrong PEM type", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: testSeed}), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed, err := DecodeSeed(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatal("DecodeSeed succeeded, want an error")
				}
				// The error must not quote the file, which is secret.
				if strings.Contains(err.Error(), "zz") || strings.Contains(err.Error(), hexSeed[2:10]) {
					t.Errorf("error %q quotes the file's content", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("DecodeSeed: %v", err)
			}
			if !bytes.Equal(seed, testSeed) {
				t.Errorf("seed = %x, want %x", seed, testSeed)
			}
		})
	}
}

// flags parses args with the shared flags, with every environment default
// the tests depend on cleared.
func flags(t *testing.T, args ...string) *Flags {
	t.Helper()
	for _, name := range []string{"MASQUE_VPC", "MASQUE_CREDENTIAL_FILE", "MASQUE_CONNECTOR_KEY_FILE", "MASQUE_CONNECTOR_KEY_ID", credEnv} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	var f Flags
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	f.Register(fs)
	if err := fs.Parse(append([]string{"-authority", "gateway.example.com", "-credential-env", credEnv, "-log-level", "error"}, args...)); err != nil {
		t.Fatal(err)
	}
	return &f
}

func TestSettingsCredentialChoice(t *testing.T) {
	keyFile := writeFile(t, []byte(hex.EncodeToString(testSeed)+"\n"))
	grantFile := writeFile(t, []byte(`{"credential":"synthetic-token","vpc":"tenant/vpc"}`))
	keyID := KeyID(testSeed)
	otherID := KeyID(make([]byte, ed25519.SeedSize))

	for _, tc := range []struct {
		name    string
		args    []string
		env     string // the grant variable's value
		wantErr string // a substring of the error, or "" for success
		wantKey bool   // the source is a Connector key
	}{
		{name: "Connector key", args: []string{"-vpc", testVPC, "-connector-key-file", keyFile}, wantKey: true},
		{name: "Connector key with its ID", args: []string{"-vpc", testVPC, "-connector-key-file", keyFile, "-connector-key-id", keyID}, wantKey: true},
		{name: "grant file", args: []string{"-credential-file", grantFile}},
		{name: "grant variable", env: `{"credential":"synthetic-token","vpc":"tenant/vpc"}`},
		{name: "neither", wantErr: "no credential"},
		{name: "grant file and key", args: []string{"-vpc", testVPC, "-credential-file", grantFile, "-connector-key-file", keyFile}, wantErr: "two credentials"},
		{name: "grant variable and key", args: []string{"-vpc", testVPC, "-connector-key-file", keyFile}, env: "synthetic-token", wantErr: "two credentials"},
		{name: "key without VPC", args: []string{"-connector-key-file", keyFile}, wantErr: "needs -vpc"},
		{name: "key ID without key", args: []string{"-credential-file", grantFile, "-connector-key-id", keyID}, wantErr: "needs -connector-key-file"},
		{name: "key ID of another key", args: []string{"-vpc", testVPC, "-connector-key-file", keyFile, "-connector-key-id", otherID}, wantErr: "not the lowercase hex"},
		{name: "unreadable key file", args: []string{"-vpc", testVPC, "-connector-key-file", filepath.Join(t.TempDir(), "missing")}, wantErr: "-connector-key-file"},
		{name: "bad key file", args: []string{"-vpc", testVPC, "-connector-key-file", writeFile(t, []byte("not a key"))}, wantErr: "want 64 hex digits"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := flags(t, tc.args...)
			if tc.env != "" {
				t.Setenv(credEnv, tc.env)
			}
			s, err := f.Settings()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Settings error = %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Settings: %v", err)
			}
			if s.Masque.VPC != testVPC {
				t.Errorf("VPC = %q, want %q", s.Masque.VPC, testVPC)
			}
			ks, isKey := s.Credential.(connect.KeySource)
			if isKey != tc.wantKey {
				t.Fatalf("credential source %T: Connector key = %v, want %v", s.Credential, isKey, tc.wantKey)
			}
			if isKey && ks.VPC() != testVPC {
				t.Errorf("key VPC = %q, want %q", ks.VPC(), testVPC)
			}
		})
	}
}

// TestConnectorKeyToken checks that a Connector key from the flags keeps
// its KeySource methods through Tag, so the client can sign for its
// gateway, and that Token signs for the authority's host.
func TestConnectorKeyToken(t *testing.T) {
	f := flags(t, "-vpc", testVPC, "-connector-key-file", writeFile(t, []byte(hex.EncodeToString(testSeed))))
	s, err := f.Settings()
	if err != nil {
		t.Fatal(err)
	}
	src := Tag(s.Credential)
	if _, ok := src.(connect.KeySource); !ok {
		t.Fatalf("Tag(%T) = %T, which is not a connect.KeySource", s.Credential, src)
	}
	token, err := Token(context.Background(), src, "Gateway.Example.com:443")
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "dck1" {
		t.Fatalf("token %q is not dck1.<payload>.<signature>", token)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Key, VPC, Aud string
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Key != KeyID(testSeed) || claims.VPC != testVPC || claims.Aud != "gateway.example.com" {
		t.Errorf("claims = %+v, want key %s, VPC %s and aud gateway.example.com", claims, KeyID(testSeed), testVPC)
	}

	// Without a gateway host the key can't sign, and the failure is
	// tagged so DownText withholds it.
	_, err = src.Credential(context.Background())
	if _, ok := errors.AsType[*SourceFailure](err); !ok {
		t.Fatalf("Credential error %v is not a *SourceFailure", err)
	}
	if got := DownText(err); strings.Contains(got, "CredentialFor") {
		t.Errorf("DownText = %q, want the source's error withheld", got)
	}
}
