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
	"time"

	"github.com/go-openapi/strfmt"
)

// FormatDate formats a strfmt.DateTime pointer as "YYYY-MM-DD", or "" if nil/zero.
func FormatDate(t *strfmt.DateTime) string {
	if t == nil {
		return ""
	}
	tm := time.Time(*t)
	if tm.IsZero() {
		return ""
	}
	return tm.Format("2006-01-02")
}

// FormatDateString formats an API time string, such as
// "2026-12-21T10:04:05Z", as "YYYY-MM-DD". Some API models carry times as
// strings, not strfmt.DateTime. It returns "" for "" and nil, and the value
// unchanged when it isn't an RFC 3339 time, so a table never hides data.
func FormatDateString(s *string) string {
	if s == nil || *s == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339Nano, *s)
	if err != nil {
		return *s
	}
	return t.Format("2006-01-02")
}
