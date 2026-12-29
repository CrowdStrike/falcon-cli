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
	"fmt"
	"io"
	"slices"
	"strings"
)

// Format represents the output format.
type Format string

const (
	FormatTable Format = "table"
	FormatJSON  Format = "json"
	FormatJSONL Format = "jsonl"
	FormatTOON  Format = "toon"
	FormatCSV   Format = "csv"
)

// Formats are the values --output accepts, in the order help lists them.
var Formats = []Format{FormatTable, FormatJSON, FormatJSONL, FormatTOON, FormatCSV}

// TableDefinition describes how to render a slice of items as a table.
type TableDefinition struct {
	// Headers is the list of column headers.
	Headers []string
	// RowFunc extracts column values from a single item.
	RowFunc func(item any) []string
	// ID is the header of the column that holds the record's ID, the last
	// column. The table format never truncates it, so it can be copied into
	// another command. Leave it empty for a table whose rows are not
	// records, such as counts.
	ID string
	// NoTruncate names other columns that the table format never
	// truncates.
	NoTruncate []string
}

// neverTruncate reports whether the column at index i is in NoTruncate.
func (d *TableDefinition) neverTruncate(i int) bool {
	if i >= len(d.Headers) {
		return false
	}
	if d.ID != "" && strings.EqualFold(d.ID, d.Headers[i]) {
		return true
	}
	for _, h := range d.NoTruncate {
		if strings.EqualFold(h, d.Headers[i]) {
			return true
		}
	}
	return false
}

// TableOptions controls table rendering behaviour.
type TableOptions struct {
	// NoTruncate disables column truncation (default: truncate to MaxColWidth).
	NoTruncate bool
	// MaxColWidth is the maximum character width per column (0 = unlimited / no truncation).
	MaxColWidth int
	// Columns, when non-empty, restricts output to the named columns (case-insensitive).
	Columns []string
	// NoHeaders suppresses the header row.
	NoHeaders bool
}

// FilterOptions controls client-side filtering and sorting applied after fetching.
type FilterOptions struct {
	// Grep filters rows to those where any column value contains this substring (case-insensitive).
	Grep string
	// SortBy sorts rows by the named column (case-insensitive). Prefix with "-" for descending.
	SortBy string
}

// Printer writes structured data to a writer.
type Printer interface {
	Print(w io.Writer, data any) error
}

// NewPrinter returns a Printer for the given format.
func NewPrinter(format Format, def *TableDefinition, tableOpts ...*TableOptions) Printer {
	// Without options, truncate to 50. With options, MaxColWidth 0 means
	// unlimited, as --max-col-width 0 documents.
	var opts *TableOptions
	if len(tableOpts) > 0 && tableOpts[0] != nil {
		opts = tableOpts[0]
	} else {
		opts = &TableOptions{MaxColWidth: 50}
	}

	switch format {
	case FormatJSON:
		return &jsonPrinter{}
	case FormatJSONL:
		return &jsonlPrinter{}
	case FormatTOON:
		return &toonPrinter{}
	case FormatCSV:
		return &csvPrinter{def: def, opts: opts}
	default:
		return &tablePrinter{def: def, opts: opts}
	}
}

// selectColumns returns the indices of the headers that columns names, in
// the order given, or every index when columns is empty. Names match in any
// case. A name that matches no header is an error that wraps
// ErrUnknownColumns and lists the valid names, so a typo fails before any
// output instead of printing blank or missing columns.
func selectColumns(headers []string, columns []string) ([]int, error) {
	if len(columns) == 0 {
		indices := make([]int, len(headers))
		for i := range headers {
			indices[i] = i
		}
		return indices, nil
	}
	var indices []int
	var unknown []string
	for _, col := range columns {
		i := slices.IndexFunc(headers, func(h string) bool { return strings.EqualFold(h, strings.TrimSpace(col)) })
		if i < 0 {
			unknown = append(unknown, strings.TrimSpace(col))
			continue
		}
		indices = append(indices, i)
	}
	if len(unknown) == 0 {
		return indices, nil
	}
	return nil, UnknownColumnsError("columns", strings.Join(columns, ","), unknown, headers)
}

// UnknownColumnsError returns the error for a --<flag> value that names
// columns the table doesn't have: "--<flag> <value>: unknown column <names>
// (valid columns: ...)". It matches ErrUnknownColumns. --columns and
// --sort-by both use it, so the message is the same for both.
func UnknownColumnsError(flag, value string, unknown, headers []string) error {
	valid := make([]string, len(headers))
	for i, h := range headers {
		valid[i] = strings.ToLower(h)
	}
	noun := "column"
	if len(unknown) > 1 {
		noun = "columns"
	}
	return &unknownColumnsError{msg: fmt.Sprintf("--%s %s: unknown %s %s (valid columns: %s)",
		flag, value, noun, strings.Join(unknown, ", "), strings.Join(valid, ", "))}
}

// CheckColumns returns the error the table and CSV printers return when
// columns names a header that headers doesn't have, or nil. Commands call it
// before the first request, so a typo fails before the API is called.
func CheckColumns(headers, columns []string) error {
	_, err := selectColumns(headers, columns)
	return err
}

// unknownColumnsError is the error selectColumns returns. It matches
// ErrUnknownColumns.
type unknownColumnsError struct{ msg string }

func (e *unknownColumnsError) Error() string { return e.msg }

func (e *unknownColumnsError) Is(target error) bool { return target == ErrUnknownColumns }

// truncate returns s truncated to maxLen with "…" suffix if needed.
func truncate(s string, maxLen int) string {
	if maxLen <= 0 || len([]rune(s)) <= maxLen {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxLen-1]) + "…"
}
