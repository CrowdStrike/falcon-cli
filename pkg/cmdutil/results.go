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
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/output"
)

// The RESULT values of a write command's per-item table.
const (
	ResultDeleted = "deleted"
	ResultFailed  = "failed"
	ResultDryRun  = "dry run"
)

// ItemResult is one row of a write command's per-item table: the record's
// ID, what happened to it, and the error when it failed.
type ItemResult struct {
	ID     string `json:"id"`
	Result string `json:"result"`
	Error  string `json:"error,omitempty"`
}

// ItemResultTable is the per-item table of a write command, with the ID
// last. header names the ID column, as the API names the field, such as
// "UUID" or "TENANT_ID".
func ItemResultTable(header string) *output.TableDefinition {
	return &output.TableDefinition{
		Headers: []string{"RESULT", "ERROR", header},
		ID:      header,
		RowFunc: func(item any) []string {
			r, ok := item.(ItemResult)
			if !ok {
				return []string{"", "", ""}
			}
			return []string{r.Result, r.Error, r.ID}
		},
	}
}

// InBatches calls do with the IDs in batches of size, in order, and returns
// a result for every ID: ok for each ID of a batch that succeeded, and
// ResultFailed with the error for each ID of a batch that failed. When do
// returns a *falcon.ItemErrors, only the IDs it names failed, each with its
// own error. It goes on after a failed batch, so one bad batch doesn't stop
// the rest, but it stops when ctx is done; the IDs it didn't try then fail
// with ctx's error.
func InBatches(ctx context.Context, ids []string, size int, ok string, do func(ctx context.Context, batch []string) error) []ItemResult {
	results := make([]ItemResult, 0, len(ids))
	for batch := range slices.Chunk(ids, size) {
		err := ctx.Err()
		if err == nil {
			err = do(ctx, batch)
		}
		var items *falcon.ItemErrors
		perItem := errors.As(err, &items)
		for _, id := range batch {
			switch {
			case perItem && items.Failed[id] != "":
				results = append(results, ItemResult{ID: id, Result: ResultFailed, Error: items.Failed[id]})
			case err != nil && !perItem:
				results = append(results, ItemResult{ID: id, Result: ResultFailed, Error: err.Error()})
			default:
				results = append(results, ItemResult{ID: id, Result: ok})
			}
		}
	}
	return results
}

// FailedItems returns an error that says how many of results failed, or nil
// when none did. A write command returns it after printing the table, so a
// script sees a non-zero exit status.
func FailedItems(results []ItemResult, verb, one, many string) error {
	failed := 0
	for _, r := range results {
		if r.Result == ResultFailed {
			failed++
		}
	}
	if failed == 0 {
		return nil
	}
	return fmt.Errorf("%d of %s not %s (see the ERROR column)", failed, Count(len(results), one, many), verb)
}

// PrintItems prints results in format, in the table that ItemResultTable
// describes.
func PrintItems(w io.Writer, format string, table *output.TableDefinition, opts *TableFormattingOptions, results []ItemResult) error {
	return output.NewPrinter(output.Format(format), table, opts.ToOutputTableOptions()).Print(w, results)
}

// PrintRecord prints the record a create or update command made or
// changed: its ID alone on one line, so id=$(falcon ... create ...) works,
// or with -o json, jsonl or toon the record. record is what the API
// returned; for an API that returns only the ID, pass
// map[string]string{"id": id}. The table and csv formats print the ID, as
// there is no table.
func PrintRecord(w io.Writer, format string, record any, id string) error {
	switch output.Format(format) {
	case output.FormatJSON, output.FormatJSONL, output.FormatTOON:
		return output.NewPrinter(output.Format(format), nil).Print(w, record)
	}
	_, err := fmt.Fprintln(w, id)
	return err
}
