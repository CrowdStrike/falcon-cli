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

package rtr

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

func TestNeedsConfirmation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		hosts    int
		byFilter bool
		want     bool
	}{
		{name: "one host by id", hosts: 1, want: false},
		{name: "two hosts by id", hosts: 2, want: true},
		{name: "one host by filter", hosts: 1, byFilter: true, want: true},
	}
	for _, tt := range tests {
		if got := needsConfirmation(tt.hosts, tt.byFilter); got != tt.want {
			t.Errorf("%s: needsConfirmation(%d, %v) = %v, want %v", tt.name, tt.hosts, tt.byFilter, got, tt.want)
		}
	}
}

func TestConfirm(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input string
		want  bool
	}{
		{input: "y\n", want: true},
		{input: "YES\n", want: true},
		{input: " yes ", want: true},
		{input: "n\n", want: false},
		{input: "\n", want: false},
		{input: "", want: false},
		{input: "yep\n", want: false},
	}
	for _, tt := range tests {
		var out bytes.Buffer
		got, err := confirm(strings.NewReader(tt.input), &out, "Proceed?")
		if err != nil {
			t.Fatalf("confirm(%q): %v", tt.input, err)
		}
		if got != tt.want {
			t.Errorf("confirm(%q) = %v, want %v", tt.input, got, tt.want)
		}
		if !strings.Contains(out.String(), "Proceed? [y/N]") {
			t.Errorf("confirm(%q) prompt = %q", tt.input, out.String())
		}
	}
}

func TestTargetsFromIDs(t *testing.T) {
	t.Parallel()
	got, err := targetsFromIDs([]string{" a ", "b", "a", ""})
	if err != nil {
		t.Fatalf("targetsFromIDs: %v", err)
	}
	if len(got) != 2 || got[0].DeviceID != "a" || got[1].DeviceID != "b" {
		t.Errorf("targetsFromIDs = %+v, want [a b]", got)
	}

	if _, err := targetsFromIDs([]string{" ", ""}); err == nil {
		t.Error("targetsFromIDs with only blanks: want error")
	}
}

func TestValidateTimeout(t *testing.T) {
	t.Parallel()
	tests := []struct {
		d       time.Duration
		wantErr bool
	}{
		{d: time.Second},
		{d: 30 * time.Second},
		{d: 5 * time.Minute},
		{d: 500 * time.Millisecond, wantErr: true},
		{d: 6 * time.Minute, wantErr: true},
		{d: 0, wantErr: true},
	}
	for _, tt := range tests {
		if err := validateTimeout(tt.d); (err != nil) != tt.wantErr {
			t.Errorf("validateTimeout(%s) error = %v, wantErr %v", tt.d, err, tt.wantErr)
		}
	}
}

func TestClientDeadline(t *testing.T) {
	t.Parallel()
	tests := []struct {
		timeout time.Duration
		want    time.Duration
	}{
		{timeout: 4 * time.Second, want: 6 * time.Second},
		{timeout: 30 * time.Second, want: 40 * time.Second},
		{timeout: 5 * time.Minute, want: 5*time.Minute + 10*time.Second},
	}
	for _, tt := range tests {
		if got := clientDeadline(tt.timeout); got != tt.want {
			t.Errorf("clientDeadline(%s) = %s, want %s", tt.timeout, got, tt.want)
		}
	}
}

func TestApplyCommandResultsAndStatus(t *testing.T) {
	t.Parallel()
	byID := map[string]*hostResult{
		"done":    {DeviceID: "done"},
		"partial": {DeviceID: "partial"},
		"failed":  {DeviceID: "failed"},
		"stderr":  {DeviceID: "stderr"},
		"blank":   {DeviceID: "blank"},
		"queued":  {DeviceID: "queued", OfflineQueued: true},
	}
	resources := map[string]models.DomainMultiStatusSensorResponse{
		"done": {
			Aid: falcon.Ptr("done"), Complete: falcon.Ptr(true),
			Stdout: falcon.Ptr("line1\nline2"), Stderr: falcon.Ptr(""),
		},
		"partial": {Aid: falcon.Ptr("partial"), Complete: falcon.Ptr(false)},
		"failed": {
			Aid: falcon.Ptr("failed"), Complete: falcon.Ptr(true),
			Errors: []*models.MsaAPIError{{Code: falcon.Ptr(int32(40401)), Message: falcon.Ptr("host is offline")}},
		},
		"stderr": {
			Aid: falcon.Ptr("stderr"), Complete: falcon.Ptr(true),
			Stderr: falcon.Ptr("Access is denied."),
		},
		"blank":   {Aid: falcon.Ptr("blank"), Complete: falcon.Ptr(true), Stderr: falcon.Ptr(" \n")},
		"unknown": {Aid: falcon.Ptr("unknown"), Complete: falcon.Ptr(true)},
	}
	applyCommandResults(byID, resources)

	want := map[string]string{
		"done":    statusComplete,
		"partial": statusIncomplete,
		"failed":  statusError,
		"stderr":  statusFailed,
		"blank":   statusComplete,
		"queued":  statusQueued,
	}
	for id, status := range want {
		if got := resultStatus(byID[id]); got != status {
			t.Errorf("resultStatus(%s) = %q, want %q", id, got, status)
		}
	}
	if byID["done"].Stdout != "line1\nline2" {
		t.Errorf("stdout = %q, want the full output", byID["done"].Stdout)
	}
	if got := byID["failed"].Errors; len(got) != 1 || got[0] != "host is offline (code 40401)" {
		t.Errorf("errors = %q", got)
	}
}

func TestRunTableRowFlattensOutput(t *testing.T) {
	t.Parallel()
	row := runTableDef.RowFunc(&hostResult{
		DeviceID: "aid", Hostname: "web-1", Status: statusError,
		Stdout: "a\n  b\tc\n", Stderr: "warn", Errors: []string{"boom"},
	})
	want := []string{"aid", "web-1", statusError, "a b c", "boom warn"}
	if strings.Join(row, "|") != strings.Join(want, "|") {
		t.Errorf("row = %q, want %q", row, want)
	}
}
