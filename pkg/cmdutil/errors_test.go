// Copyright (c) 2026 CrowdStrike, Inc.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package cmdutil

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security_detections"
	"github.com/go-openapi/runtime"
)

const iomQueries = "CspmEvaluationsIomQueries"

func TestStatusCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		err      error
		wantCode int
		wantOK   bool
	}{
		{"runtime.APIError", runtime.NewAPIError("op", nil, 418), 418, true},
		{"typed 403", cloud_security_detections.NewCspmEvaluationsIomQueriesForbidden(), 403, true},
		{"wrapped typed 429", fmt.Errorf("ctx: %w", cloud_security_detections.NewCspmEvaluationsIomQueriesTooManyRequests()), 429, true},
		{"plain error", errors.New("dial tcp: connection refused"), 0, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, ok := StatusCode(tt.err)
			if code != tt.wantCode || ok != tt.wantOK {
				t.Errorf("StatusCode() = (%d, %v), want (%d, %v)", code, ok, tt.wantCode, tt.wantOK)
			}
		})
	}
}

func TestHandleAPIError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want string
	}{
		{"generic 403 names scope", runtime.NewAPIError("op", nil, 403), "Required scope: CSPM Assessment: Read"},
		{"typed 403 names scope", cloud_security_detections.NewCspmEvaluationsIomQueriesForbidden(), "Required scope: CSPM Assessment: Read"},
		{"typed 401", cloud_security_detections.NewCspmEvaluationsIomQueriesUnauthorized(), "authentication failed (HTTP 401)"},
		{"typed 429", cloud_security_detections.NewCspmEvaluationsIomQueriesTooManyRequests(), "rate limited (HTTP 429)"},
		{"typed 500", cloud_security_detections.NewCspmEvaluationsIomQueriesInternalServerError(), "Falcon API server error"},
		{"plain error keeps operation", errors.New("boom"), iomQueries + ": boom"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := HandleAPIError(tt.err, iomQueries)
			if got == nil || !strings.Contains(got.Error(), tt.want) {
				t.Errorf("HandleAPIError() = %v, want it to contain %q", got, tt.want)
			}
		})
	}
}

func TestHandleAPIError_Nil(t *testing.T) {
	t.Parallel()
	if err := HandleAPIError(nil, iomQueries); err != nil {
		t.Errorf("HandleAPIError(nil) = %v, want nil", err)
	}
}

func TestHandleAPIError_KeepsChainForPlainErrors(t *testing.T) {
	t.Parallel()
	base := errors.New("boom")
	if got := HandleAPIError(base, iomQueries); !errors.Is(got, base) {
		t.Errorf("HandleAPIError() = %v, want it to wrap %v", got, base)
	}
}
