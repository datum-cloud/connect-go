// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"context"
	"testing"

	"go.datum.net/connect-go/internal/core"
)

// A driver that dials again during a run, as the MASQUE driver does to move
// back to HTTP/3, gets the source's current credential from the reporter,
// not the one the run began with.
func TestReporterFetchesCurrentCredential(t *testing.T) {
	got := make(chan Credential, 1)
	d := &fakeDriver{steps: []step{func(ctx context.Context, _ Credential, r core.Reporter) error {
		r.Up(testNetwork, Path{Transport: "h2", Fallback: true})
		f, ok := r.(core.CredentialFetcher)
		if !ok {
			t.Error("the Client's reporter is not a core.CredentialFetcher")
			got <- nil
		} else {
			cred, err := f.Credential(ctx)
			if err != nil {
				t.Errorf("Credential = %v", err)
			}
			got <- cred
		}
		<-ctx.Done()
		return ctx.Err()
	}}}
	c := newTestClient(t, d, &seqSource{creds: []Credential{BearerToken("t1"), BearerToken("t2")}})
	run(t.Context(), c)

	if cred := <-got; !core.Equal(cred, BearerToken("t2")) {
		t.Errorf("reporter's credential = %v, want t2, the source's next one", cred)
	}
	if used := d.usedCreds(); len(used) != 1 || !core.Equal(used[0], BearerToken("t1")) {
		t.Errorf("Run got %v, want t1", used)
	}
}
