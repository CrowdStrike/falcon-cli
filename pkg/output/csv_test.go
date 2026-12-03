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
	"errors"
	"strings"
	"testing"
)

type csvItem struct {
	ID   string
	Name string
	Note string
}

var csvItemDef = &TableDefinition{
	Headers: []string{"ID", "NAME", "NOTE"},
	RowFunc: func(item any) []string {
		r, ok := item.(*csvItem)
		if !ok || r == nil {
			return nil
		}
		return []string{r.ID, r.Name, r.Note}
	},
}

func TestCSVPrinter(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("x", 120)

	tests := []struct {
		name string
		data any
		opts *TableOptions
		want string
	}{
		{
			name: "plain values",
			data: []*csvItem{{ID: "a1", Name: "alpha", Note: "ok"}},
			want: "ID,NAME,NOTE\na1,alpha,ok\n",
		},
		{
			name: "comma is quoted",
			data: []*csvItem{{ID: "a1", Name: "smith, john", Note: ""}},
			want: "ID,NAME,NOTE\na1,\"smith, john\",\n",
		},
		{
			name: "double quote is doubled",
			data: []*csvItem{{ID: "a1", Name: `say "hi"`, Note: ""}},
			want: "ID,NAME,NOTE\na1,\"say \"\"hi\"\"\",\n",
		},
		{
			name: "embedded newline is quoted",
			data: []*csvItem{{ID: "a1", Name: "line1\nline2", Note: ""}},
			want: "ID,NAME,NOTE\na1,\"line1\nline2\",\n",
		},
		{
			name: "unicode passes through",
			data: []*csvItem{{ID: "ü1", Name: "東京", Note: "✅ café"}},
			want: "ID,NAME,NOTE\nü1,東京,✅ café\n",
		},
		{
			name: "empty slice prints only header",
			data: []*csvItem{},
			want: "ID,NAME,NOTE\n",
		},
		{
			name: "nil data prints only header",
			data: nil,
			want: "ID,NAME,NOTE\n",
		},
		{
			name: "single item that is not a slice",
			data: &csvItem{ID: "a1", Name: "alpha", Note: "ok"},
			want: "ID,NAME,NOTE\na1,alpha,ok\n",
		},
		{
			name: "long values are never truncated",
			data: []*csvItem{{ID: "a1", Name: long, Note: ""}},
			opts: &TableOptions{MaxColWidth: 10},
			want: "ID,NAME,NOTE\na1," + long + ",\n",
		},
		{
			name: "no headers",
			data: []*csvItem{{ID: "a1", Name: "alpha", Note: "ok"}},
			opts: &TableOptions{NoHeaders: true},
			want: "a1,alpha,ok\n",
		},
		{
			name: "column selection and order",
			data: []*csvItem{{ID: "a1", Name: "alpha", Note: "ok"}},
			opts: &TableOptions{Columns: []string{"note", "id"}},
			want: "NOTE,ID\nok,a1\n",
		},
		{
			name: "short row is padded with empty fields",
			data: []*csvItem{nil},
			want: "ID,NAME,NOTE\n,,\n",
		},
		{
			name: "formula-like values are written unchanged",
			data: []*csvItem{{ID: "=1+1", Name: "@sum", Note: "-2"}},
			want: "ID,NAME,NOTE\n=1+1,@sum,-2\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			if err := NewPrinter(FormatCSV, csvItemDef, tt.opts).Print(&buf, tt.data); err != nil {
				t.Fatalf("Print: %v", err)
			}
			if got := buf.String(); got != tt.want {
				t.Errorf("got:\n%q\nwant:\n%q", got, tt.want)
			}
		})
	}
}

func TestCSVPrinter_NoTableDefinition(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	err := NewPrinter(FormatCSV, nil).Print(&buf, []*csvItem{{ID: "a1"}})
	if !errors.Is(err, ErrNoTableDefinition) {
		t.Fatalf("got error %v, want ErrNoTableDefinition", err)
	}
	if buf.Len() != 0 {
		t.Errorf("expected no output, got %q", buf.String())
	}
}
