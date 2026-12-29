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

package output

import (
	"bytes"
	"testing"
)

type jsonItem struct {
	ID string `json:"id"`
}

func TestJSONPrinters(t *testing.T) {
	t.Parallel()

	two := []*jsonItem{{ID: "a"}, {ID: "b"}}
	tests := []struct {
		name   string
		format Format
		data   any
		want   string
	}{
		{name: "json list", format: FormatJSON, data: two, want: "[\n  {\n    \"id\": \"a\"\n  },\n  {\n    \"id\": \"b\"\n  }\n]\n"},
		{name: "json empty list is []", format: FormatJSON, data: []*jsonItem{}, want: "[]\n"},
		{name: "json nil list is []", format: FormatJSON, data: []*jsonItem(nil), want: "[]\n"},
		{name: "json untyped nil is []", format: FormatJSON, data: nil, want: "[]\n"},
		{name: "jsonl untyped nil prints nothing", format: FormatJSONL, data: nil, want: ""},
		{name: "json single object", format: FormatJSON, data: &jsonItem{ID: "a"}, want: "{\n  \"id\": \"a\"\n}\n"},
		{name: "jsonl one object per line", format: FormatJSONL, data: two, want: "{\"id\":\"a\"}\n{\"id\":\"b\"}\n"},
		{name: "jsonl empty list prints nothing", format: FormatJSONL, data: []*jsonItem{}, want: ""},
		{name: "jsonl single object", format: FormatJSONL, data: &jsonItem{ID: "a"}, want: "{\"id\":\"a\"}\n"},
		{name: "jsonl pointer to slice", format: FormatJSONL, data: &two, want: "{\"id\":\"a\"}\n{\"id\":\"b\"}\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			if err := NewPrinter(tt.format, nil).Print(&buf, tt.data); err != nil {
				t.Fatalf("Print() error = %v", err)
			}
			if buf.String() != tt.want {
				t.Errorf("Print() =\n%q\nwant\n%q", buf.String(), tt.want)
			}
		})
	}
}
