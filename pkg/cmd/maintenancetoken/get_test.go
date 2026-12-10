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

package maintenancetoken

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestGetOptionsValidate(t *testing.T) {
	t.Parallel()

	const msg = "INC-1"
	tests := []struct {
		name    string
		opts    getOptions
		wantErr error
		wantSub string
		wantIDs []string
	}{
		{name: "no target", opts: getOptions{AuditMessage: msg}, wantErr: ErrNoTarget},
		{name: "only blank device ids", opts: getOptions{DeviceIDs: []string{" ", ""}, AuditMessage: msg}, wantErr: ErrNoTarget},
		{name: "device ids and bulk", opts: getOptions{DeviceIDs: []string{"a"}, Bulk: true, AuditMessage: msg}, wantErr: ErrConflictingTargets},
		{name: "device ids and filter", opts: getOptions{DeviceIDs: []string{"a"}, Filter: "hostname:'x'", AuditMessage: msg}, wantErr: ErrConflictingTargets},
		{name: "bulk and filter", opts: getOptions{Bulk: true, Filter: "hostname:'x'", AuditMessage: msg}, wantErr: ErrConflictingTargets},
		{name: "missing audit message", opts: getOptions{Bulk: true}, wantErr: ErrNoAuditMessage},
		{name: "blank audit message", opts: getOptions{Bulk: true, AuditMessage: "   "}, wantErr: ErrNoAuditMessage},
		{name: "filter max-devices zero", opts: getOptions{Filter: "hostname:'x'", MaxDevices: 0, AuditMessage: msg}, wantSub: "--max-devices"},
		{name: "filter max-devices too large", opts: getOptions{Filter: "hostname:'x'", MaxDevices: maxQueryLimit + 1, AuditMessage: msg}, wantSub: "--max-devices"},
		{name: "bulk ok", opts: getOptions{Bulk: true, AuditMessage: msg}},
		{name: "filter ok", opts: getOptions{Filter: "hostname:'x'", MaxDevices: defaultMaxDevices, AuditMessage: msg}},
		{name: "max-devices ignored without filter", opts: getOptions{Bulk: true, MaxDevices: 0, AuditMessage: msg}},
		{
			name:    "device ids trimmed and deduped in order",
			opts:    getOptions{DeviceIDs: []string{" b ", "a", "b", "", "a"}, AuditMessage: msg},
			wantIDs: []string{"b", "a"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o := tt.opts
			err := o.validate()

			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("got %v, want %v", err, tt.wantErr)
				}
			case tt.wantSub != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantSub) {
					t.Fatalf("got %v, want error containing %q", err, tt.wantSub)
				}
			default:
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			}

			if tt.wantIDs != nil && !slices.Equal(o.DeviceIDs, tt.wantIDs) {
				t.Errorf("DeviceIDs = %v, want %v", o.DeviceIDs, tt.wantIDs)
			}
		})
	}
}

// TestRunGetValidatesBeforeClient checks that bad flags fail before any client
// is built, so a typo never reaches the API.
func TestRunGetValidatesBeforeClient(t *testing.T) {
	t.Parallel()

	// A nil Factory panics if runGet tries to build a client.
	err := runGet(t.Context(), &getOptions{Bulk: true})
	if !errors.Is(err, ErrNoAuditMessage) {
		t.Fatalf("got %v, want %v", err, ErrNoAuditMessage)
	}
}
