// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package masque

import (
	"net/http"
	"strings"
	"testing"
)

func TestStatusErrorProxyStatus(t *testing.T) {
	tests := []struct {
		name        string
		values      []string
		wantError   string
		wantDetails string
		wantText    string // in Error()
	}{
		{
			name:        "error and details",
			values:      []string{`example-proxy; error=http_request_denied; details="credential expired"`},
			wantError:   "http_request_denied",
			wantDetails: "credential expired",
			wantText:    "403 Forbidden (http_request_denied: credential expired)",
		},
		{
			name:      "error only",
			values:    []string{`example-proxy; error=connection_limit_reached`},
			wantError: "connection_limit_reached",
			wantText:  "403 Forbidden (connection_limit_reached)",
		},
		{
			name:        "first member with an error is the cause",
			values:      []string{`origin-proxy; error=destination_unavailable; details="path not ready", edge-proxy; error=http_response_incomplete`},
			wantError:   "destination_unavailable",
			wantDetails: "path not ready",
		},
		{
			name:        "members without an error are skipped, across header lines",
			values:      []string{`origin-proxy; received-status=403`, `edge-proxy; error="http_request_denied"; details="revoked"`},
			wantError:   "http_request_denied",
			wantDetails: "revoked",
		},
		{name: "no error parameter", values: []string{`example-proxy; details="ignored"`}, wantText: "403 Forbidden"},
		{name: "malformed", values: []string{`example-proxy; error=`}, wantText: "403 Forbidden"},
		{name: "absent", wantText: "403 Forbidden"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := http.Header{}
			for _, v := range tt.values {
				header.Add("Proxy-Status", v)
			}
			e := newStatusError(HTTPH3, http.StatusForbidden, header)
			if e.ProxyError != tt.wantError || e.ProxyDetails != tt.wantDetails {
				t.Errorf("ProxyError, ProxyDetails = %q, %q, want %q, %q", e.ProxyError, e.ProxyDetails, tt.wantError, tt.wantDetails)
			}
			if tt.wantText != "" && !strings.HasSuffix(e.Error(), tt.wantText) {
				t.Errorf("Error() = %q, want it to end with %q", e.Error(), tt.wantText)
			}
		})
	}
}
