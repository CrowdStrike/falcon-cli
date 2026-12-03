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
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// ErrNoTableDefinition is returned when a format that renders columns (such
// as CSV) is requested from a command that has no TableDefinition.
var ErrNoTableDefinition = errors.New("this command does not support column-based output")

// ErrUnknownColumns is returned by the CSV printer when --columns names no
// known column, so a typo fails loudly instead of producing an empty file.
var ErrUnknownColumns = errors.New("no known columns selected")

// csvPrinter writes one record per item using the TableDefinition headers and
// RowFunc, with RFC 4180-style quoting and LF line endings. Values are written
// in full: the truncation and width options of the table format are ignored.
// Columns and NoHeaders are honoured.
type csvPrinter struct {
	def  *TableDefinition
	opts *TableOptions
}

func (p *csvPrinter) Print(w io.Writer, data any) error {
	if p.def == nil {
		return fmt.Errorf("--output %s: %w", FormatCSV, ErrNoTableDefinition)
	}

	activeIdx := columnIndices(p.def.Headers, p.opts.Columns)
	if len(activeIdx) == 0 {
		valid := make([]string, len(p.def.Headers))
		for i, h := range p.def.Headers {
			valid[i] = strings.ToLower(h)
		}
		return fmt.Errorf("--columns %s: %w (valid columns: %s)",
			strings.Join(p.opts.Columns, ","), ErrUnknownColumns, strings.Join(valid, ", "))
	}

	cw := csv.NewWriter(w)
	record := make([]string, len(activeIdx))
	write := func(cols []string) error {
		for j, i := range activeIdx {
			record[j] = ""
			if i < len(cols) {
				record[j] = cols[i]
			}
		}
		// csv.Writer renders a lone empty field as a blank line, which
		// readers (including csv.Reader) skip, dropping the row. Write an
		// explicit empty quoted field instead.
		if len(record) == 1 && record[0] == "" {
			cw.Flush()
			if err := cw.Error(); err != nil {
				return err
			}
			_, err := io.WriteString(w, `""`+"\n")
			return err
		}
		return cw.Write(record)
	}

	if !p.opts.NoHeaders {
		if err := write(p.def.Headers); err != nil {
			return fmt.Errorf("writing CSV header: %w", err)
		}
	}

	v := reflect.ValueOf(data)
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	switch {
	case !v.IsValid():
		// nil data or nil pointer: header only.
	case v.Kind() == reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			if err := write(p.def.RowFunc(v.Index(i).Interface())); err != nil {
				return fmt.Errorf("writing CSV row: %w", err)
			}
		}
	default:
		if err := write(p.def.RowFunc(data)); err != nil {
			return fmt.Errorf("writing CSV row: %w", err)
		}
	}

	cw.Flush()
	if err := cw.Error(); err != nil {
		return fmt.Errorf("writing CSV: %w", err)
	}
	return nil
}
