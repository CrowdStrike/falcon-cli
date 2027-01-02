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

type tableErrorWriter struct {
	err error
}

func (w tableErrorWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func TestTablePrinterWriteError(t *testing.T) {
	t.Parallel()

	writeErr := errors.New("output destination rejected write")
	item := &csvItem{ID: "a1", Name: "example"}
	tests := []struct {
		name string
		opts TableOptions
		data any
	}{
		{name: "header", opts: TableOptions{Columns: []string{"id"}}},
		{name: "row", opts: TableOptions{Columns: []string{"id"}, NoHeaders: true}, data: []*csvItem{item}},
		{name: "single record", opts: TableOptions{Columns: []string{"id"}, NoHeaders: true}, data: item},
		{name: "buffered output", data: []*csvItem{item}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := NewPrinter(FormatTable, csvItemDef, &tt.opts).Print(tableErrorWriter{err: writeErr}, tt.data)
			if !errors.Is(err, writeErr) {
				t.Errorf("Print error = %v, want %v", err, writeErr)
			}
		})
	}
}

func TestTablePrinterMaxColWidth(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("x", 120)

	tests := []struct {
		name    string
		opts    []*TableOptions
		wantLen int
	}{
		{name: "no options defaults to 50", opts: nil, wantLen: 50},
		{name: "nil options defaults to 50", opts: []*TableOptions{nil}, wantLen: 50},
		{name: "explicit width", opts: []*TableOptions{{MaxColWidth: 10}}, wantLen: 10},
		{name: "zero width is unlimited", opts: []*TableOptions{{MaxColWidth: 0}}, wantLen: 120},
		{name: "no-truncate", opts: []*TableOptions{{NoTruncate: true, MaxColWidth: 10}}, wantLen: 120},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			p := NewPrinter(FormatTable, csvItemDef, tt.opts...)
			if err := p.Print(&buf, []*csvItem{{ID: "a", Name: "b", Note: long}}); err != nil {
				t.Fatalf("Print: %v", err)
			}
			lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
			fields := strings.Fields(lines[len(lines)-1])
			note := fields[len(fields)-1]
			if got := len([]rune(note)); got != tt.wantLen {
				t.Errorf("note column has %d runes, want %d (%q)", got, tt.wantLen, note)
			}
		})
	}
}

// TestUnknownColumns checks that --columns names that match no column fail
// in the table and CSV formats, before any output, and list the valid names.
// A name that does match is shown even when another doesn't.
func TestUnknownColumns(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		format  Format
		columns []string
		wantErr string
	}{
		{name: "table, none known", format: FormatTable, columns: []string{"bogus"}, wantErr: `--columns bogus: unknown column bogus (valid columns: id, name, note)`},
		{name: "table, one unknown", format: FormatTable, columns: []string{"id", "bogus"}, wantErr: `--columns id,bogus: unknown column bogus (valid columns: id, name, note)`},
		{name: "table, two unknown", format: FormatTable, columns: []string{"x", "id", "y"}, wantErr: `--columns x,id,y: unknown columns x, y (valid columns: id, name, note)`},
		{name: "csv, one unknown", format: FormatCSV, columns: []string{"ID", "nope"}, wantErr: `--columns ID,nope: unknown column nope (valid columns: id, name, note)`},
		{name: "table, any case", format: FormatTable, columns: []string{"ID", "Name"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			err := NewPrinter(tt.format, csvItemDef, &TableOptions{Columns: tt.columns}).Print(&buf, []*csvItem{{ID: "a1", Name: "n"}})
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Print: %v", err)
				}
				return
			}
			if err == nil || err.Error() != tt.wantErr || !errors.Is(err, ErrUnknownColumns) {
				t.Fatalf("Print error = %v, want ErrUnknownColumns %q", err, tt.wantErr)
			}
			if buf.Len() != 0 {
				t.Errorf("printed %q before the error", buf.String())
			}
		})
	}
}

// TestTablePrinter_IDNeverTruncated checks that the ID column stays whole
// at any --max-col-width, while other columns are cut.
func TestTablePrinter_IDNeverTruncated(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 80)
	def := &TableDefinition{
		Headers: []string{"NAME", "DEVICE_ID"},
		ID:      "DEVICE_ID",
		RowFunc: func(any) []string { return []string{long, long} },
	}
	var buf bytes.Buffer
	if err := NewPrinter(FormatTable, def, &TableOptions{MaxColWidth: 10, NoHeaders: true}).Print(&buf, []int{1}); err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(buf.String())
	if len(fields) != 2 || len([]rune(fields[0])) != 10 || fields[1] != long {
		t.Errorf("row = %q, want NAME cut to 10 and DEVICE_ID whole", fields)
	}
}
