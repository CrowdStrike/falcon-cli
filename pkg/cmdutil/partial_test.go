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

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
)

func TestTruncated(t *testing.T) {
	t.Parallel()

	errBoom := errors.New("boom")
	tests := []struct {
		name       string
		err        error
		wantOK     bool
		wantErr    error  // nil means no error
		wantSubstr string // substring of the error
	}{
		{name: "nil", err: nil, wantOK: true},
		{name: "stopped at --max-results", err: fmt.Errorf("%w (500)", falcon.ErrMaxResults), wantOK: true},
		{
			name: "stopped at the API's deepest offset", err: fmt.Errorf("%w (10000)", falcon.ErrMaxOffset),
			wantOK: true, wantErr: ErrIncomplete, wantSubstr: "more containers match",
		},
		{name: "other error", err: errBoom, wantOK: false, wantErr: errBoom},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := Truncated(tt.err, "containers")
			if ok != tt.wantOK {
				t.Errorf("ok = %v, want %v", ok, tt.wantOK)
			}
			if tt.wantErr == nil {
				if got != nil {
					t.Errorf("err = %v, want nil", got)
				}
				return
			}
			if !errors.Is(got, tt.wantErr) {
				t.Errorf("err = %v, want it to match %v", got, tt.wantErr)
			}
			if !strings.Contains(fmt.Sprint(got), tt.wantSubstr) {
				t.Errorf("err = %q, want it to contain %q", got, tt.wantSubstr)
			}
		})
	}
}

func TestTruncated_KeepsTheCap(t *testing.T) {
	t.Parallel()
	got, _ := Truncated(fmt.Errorf("%w (10000)", falcon.ErrMaxOffset), "images")
	if !errors.Is(got, falcon.ErrMaxOffset) || !strings.Contains(got.Error(), "(10000)") {
		t.Errorf("err = %v, want it to wrap ErrMaxOffset and name the cap", got)
	}
}

func TestNotFound(t *testing.T) {
	t.Parallel()

	if err := NotFound(nil, 3, "host"); err != nil {
		t.Errorf("NotFound(nil) = %v, want nil", err)
	}
	err := NotFound([]string{"a", "b"}, 3, "host")
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("NotFound() = %v, want ErrIncomplete", err)
	}
	if want := "2 of 3 IDs did not match any host: a, b"; !strings.Contains(err.Error(), want) {
		t.Errorf("NotFound() = %q, want it to contain %q", err, want)
	}
}
