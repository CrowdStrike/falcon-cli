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

import "testing"

func TestNormalizeCID(t *testing.T) {
	t.Parallel()

	const cid = "0123456789abcdef0123456789abcdef"
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: ""},
		{name: "already normalized", in: cid, want: cid},
		{name: "uppercase", in: "0123456789ABCDEF0123456789ABCDEF", want: cid},
		{name: "checksum suffix", in: cid + "-1a", want: cid},
		{name: "uppercase with checksum", in: "0123456789ABCDEF0123456789ABCDEF-1A", want: cid},
		{name: "surrounding whitespace", in: "  " + cid + "-42\n", want: cid},
		{name: "short value keeps suffix", in: "abc-12", want: "abc-12"},
		{name: "three-char suffix kept", in: cid + "-123", want: cid + "-123"},
		{name: "non-hex suffix kept", in: cid + "-zz", want: cid + "-zz"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := NormalizeCID(tt.in); got != tt.want {
				t.Errorf("NormalizeCID(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestIsCID(t *testing.T) {
	t.Parallel()

	const cid = "0123456789abcdef0123456789abcdef"
	for in, want := range map[string]bool{
		cid:                                true,
		"":                                 false,
		cid[:31]:                           false,
		cid + "0":                          false,
		cid + "-1a":                        false, // NormalizeCID strips this first
		"0123456789ABCDEF0123456789ABCDEF": false, // and lowercases
		"g" + cid[1:]:                      false,
	} {
		if got := IsCID(in); got != want {
			t.Errorf("IsCID(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestAPIConfigNormalizesMemberCID(t *testing.T) {
	t.Parallel()

	cfg := Config{
		ClientID:     "id",
		ClientSecret: "secret",
		MemberCID:    "0123456789ABCDEF0123456789ABCDEF-1A",
	}
	if got, want := cfg.APIConfig("").MemberCID, "0123456789abcdef0123456789abcdef"; got != want {
		t.Errorf("APIConfig().MemberCID = %q, want %q", got, want)
	}
}
