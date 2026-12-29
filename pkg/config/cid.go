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

package config

import (
	"regexp"
	"strings"
)

// cidWithChecksumRe matches a 32-hex-digit CID followed by the two-digit
// checksum the Falcon console shows (e.g. "0123...cdef-1a").
var cidWithChecksumRe = regexp.MustCompile(`^([0-9a-f]{32})-[0-9a-f]{2}$`)

// cidRe matches a normalized CID: 32 lowercase hex digits.
var cidRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// IsCID reports whether cid, after NormalizeCID, is a well-formed CID.
func IsCID(cid string) bool {
	return cidRe.MatchString(cid)
}

// NormalizeCID returns cid in the form the Falcon API expects: trimmed,
// lowercase, and without the "-XX" checksum suffix that the console appends
// when a CID is copied. Values that are not a CID with a checksum are only
// trimmed and lowercased, so the API still reports them as invalid.
func NormalizeCID(cid string) string {
	cid = strings.ToLower(strings.TrimSpace(cid))
	if m := cidWithChecksumRe.FindStringSubmatch(cid); m != nil {
		return m[1]
	}
	return cid
}
