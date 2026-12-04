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

package hosts

import (
	"slices"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/models"
)

func TestHostRow(t *testing.T) {
	t.Parallel()

	id := "4f1a7c2e9b3d4e5f8a6b0c1d2e3f4a5b"
	tests := []struct {
		name string
		in   *models.DeviceapiDeviceSwagger
		want []string
	}{
		{
			name: "fully populated device",
			in: &models.DeviceapiDeviceSwagger{
				DeviceID:     &id,
				Hostname:     "web-01",
				PlatformName: "Linux",
				OsVersion:    "Ubuntu 22.04",
				Status:       "normal",
				LastSeen:     "2026-11-30T18:04:11Z",
				AgentVersion: "7.18.17106.0",
				LocalIP:      "10.0.4.21",
				Tags:         []string{"FalconGroupingTags/prod", "FalconGroupingTags/web"},
				Groups:       []string{"a1b2c3"},
			},
			want: []string{id, "web-01", "Linux", "Ubuntu 22.04", "normal", "2026-11-30", "7.18.17106.0", "10.0.4.21", "2", "1"},
		},
		{
			name: "sparse device with nil ID and unparseable timestamp",
			in:   &models.DeviceapiDeviceSwagger{Hostname: "lonely", LastSeen: "yesterday"},
			want: []string{"", "lonely", "", "", "", "yesterday", "", "", "0", "0"},
		},
		{
			name: "nil device",
			in:   nil,
			want: make([]string, len(hostHeaders)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := hostRow(tt.in)
			if len(got) != len(hostHeaders) {
				t.Fatalf("row has %d columns, headers have %d", len(got), len(hostHeaders))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("hostRow() =\n  %q\nwant\n  %q", got, tt.want)
			}
		})
	}
}

func TestHostTableDefRejectsWrongType(t *testing.T) {
	t.Parallel()

	got := hostTableDef.RowFunc("not a device")
	if len(got) != len(hostHeaders) {
		t.Fatalf("row has %d columns, want %d", len(got), len(hostHeaders))
	}
}

func TestFormatTimestamp(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in, want string
	}{
		{"", ""},
		{"2026-11-30T18:04:11Z", "2026-11-30"},
		{"2026-11-30T23:59:59-05:00", "2026-11-30"},
		{"not-a-date", "not-a-date"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			if got := formatTimestamp(tt.in); got != tt.want {
				t.Errorf("formatTimestamp(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestNormalizeIDs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{"trims and drops empty", []string{" a ", "", "  ", "b"}, []string{"a", "b"}},
		{"dedupes preserving order", []string{"b", "a", "b", "a", "c"}, []string{"b", "a", "c"}},
		{"all empty", []string{"", " "}, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := normalizeIDs(tt.in); !slices.Equal(got, tt.want) {
				t.Errorf("normalizeIDs(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestMissingIDs(t *testing.T) {
	t.Parallel()

	upper := "ABC123"
	lower := "def456"
	devices := []*models.DeviceapiDeviceSwagger{
		{DeviceID: &upper},
		{DeviceID: &lower},
		{DeviceID: nil},
		nil,
	}

	tests := []struct {
		name      string
		requested []string
		want      []string
	}{
		{"all found, case-insensitive", []string{"abc123", "DEF456"}, nil},
		{"reports missing in request order", []string{"zzz", "abc123", "yyy"}, []string{"zzz", "yyy"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := missingIDs(tt.requested, devices); !slices.Equal(got, tt.want) {
				t.Errorf("missingIDs(%q) = %q, want %q", tt.requested, got, tt.want)
			}
		})
	}
}
