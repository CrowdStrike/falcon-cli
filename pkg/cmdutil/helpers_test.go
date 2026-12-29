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
	"testing"
	"time"

	"github.com/go-openapi/strfmt"
)

func TestFormatDate(t *testing.T) {
	t.Parallel()
	d := strfmt.DateTime(time.Date(2026, 12, 21, 23, 59, 0, 0, time.UTC))
	zero := strfmt.DateTime{}
	for _, tt := range []struct {
		in   *strfmt.DateTime
		want string
	}{{&d, "2026-12-21"}, {&zero, ""}, {nil, ""}} {
		if got := FormatDate(tt.in); got != tt.want {
			t.Errorf("FormatDate(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestFormatDateString(t *testing.T) {
	t.Parallel()
	str := func(s string) *string { return &s }
	for _, tt := range []struct {
		in   *string
		want string
	}{
		{str("2026-12-21T10:04:05Z"), "2026-12-21"},
		{str("2026-12-21T10:04:05.123Z"), "2026-12-21"},
		{str("2026-12-21T23:04:05-05:00"), "2026-12-21"},
		{str("yesterday"), "yesterday"},
		{str(""), ""},
		{nil, ""},
	} {
		if got := FormatDateString(tt.in); got != tt.want {
			t.Errorf("FormatDateString(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
