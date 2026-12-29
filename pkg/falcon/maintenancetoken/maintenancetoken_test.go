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

package maintenancetoken_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/maintenancetoken"
)

const revealPath = "/policy/combined/reveal-uninstall-token/v1"

type revealBody struct {
	DeviceID     string `json:"device_id"`
	AuditMessage string `json:"audit_message"`
}

func TestReveal(t *testing.T) {
	t.Parallel()
	var got revealBody
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != revealPath {
			http.NotFound(w, r)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": []map[string]any{{"device_id": "aid1", "seed_id": 7, "uninstall_token": "tok1"}},
		})
	}))

	tok, err := maintenancetoken.Reveal(t.Context(), c, "aid1", "INC-1")
	if err != nil {
		t.Fatalf("Reveal() error = %v", err)
	}
	if *tok.UninstallToken != "tok1" || *tok.DeviceID != "aid1" {
		t.Errorf("Reveal() = %+v, want aid1 / tok1", tok)
	}
	if got.DeviceID != "aid1" || got.AuditMessage != "INC-1" {
		t.Errorf("request body = %+v, want device_id aid1 and audit_message INC-1", got)
	}
}

func TestReveal_FillsMissingDeviceID(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": []map[string]any{{"uninstall_token": "tok-bulk"}},
		})
	}))

	tok, err := maintenancetoken.Reveal(t.Context(), c, maintenancetoken.BulkDeviceID, "CHG-1")
	if err != nil {
		t.Fatalf("Reveal() error = %v", err)
	}
	if tok.DeviceID == nil || *tok.DeviceID != maintenancetoken.BulkDeviceID {
		t.Errorf("Reveal().DeviceID = %v, want %q", tok.DeviceID, maintenancetoken.BulkDeviceID)
	}
}

func TestReveal_Errors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		deviceID string
		status   int
		body     any
		want     []string
	}{
		{
			name: "forbidden names the scope and device", deviceID: "aid1", status: http.StatusForbidden,
			body: map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}},
			want: []string{"device aid1", string(falcon.ScopeSensorUpdatePoliciesWrite)},
		},
		{
			name: "no token", deviceID: "aid1", status: http.StatusOK,
			body: map[string]any{"resources": []map[string]any{{"device_id": "aid1"}}},
			want: []string{"reveal device aid1: no token returned"},
		},
		{
			name: "payload errors", deviceID: maintenancetoken.BulkDeviceID, status: http.StatusOK,
			body: map[string]any{"errors": []map[string]any{{"code": 500, "message": "boom"}}, "resources": []any{}},
			want: []string{"reveal bulk token"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				falcontest.WriteJSON(t, w, tt.status, tt.body)
			}))

			_, err := maintenancetoken.Reveal(t.Context(), c, tt.deviceID, "INC-1")
			if err == nil {
				t.Fatal("Reveal() error = nil, want an error")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("Reveal() error = %q, want it to contain %q", err, w)
				}
			}
		})
	}
}
