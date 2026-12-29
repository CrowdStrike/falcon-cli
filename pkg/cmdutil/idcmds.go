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
	"fmt"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// GetCmd describes a get command: one that prints records by ID. NewGetCmd
// builds it the way the command standard says, so each get has the same
// arguments, stdin, flags and exit status.
type GetCmd[T any] struct {
	// Arg names the ID argument in the usage line, such as "id", "uuid"
	// or "account-id".
	Arg string
	// Noun is what one record is, such as "cloud group". The errors use it,
	// and its plural is Noun+"s" unless Plural is set. IDs names the IDs in
	// the errors, Noun+" IDs" unless set, such as "policy rule UUIDs".
	Noun, Plural, IDs string
	// Short, Long, Example and Annotations are as for cobra.Command. Long
	// is the first paragraph; NewGetCmd adds how to give the IDs and what
	// the exit status is.
	Short, Long, Example string
	Annotations          map[string]string
	// Table is the table the records print in.
	Table *output.TableDefinition
	// Get fetches the records with the given IDs, in batches.
	Get func(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]T, error)
	// ID returns a record's ID, to find the IDs that matched nothing.
	ID func(T) string
}

// NewGetCmd returns the get command that g describes. It takes one or more
// IDs as arguments, or "-" to read them from stdin, prints the records it
// found, and then fails with NotFound for the IDs that matched nothing.
func NewGetCmd[T any](f *factory.Factory, g GetCmd[T]) *cobra.Command {
	var out string
	var table TableFormattingOptions
	plural := pluralOf(g.Noun, g.Plural)
	cmd := &cobra.Command{
		Use:         "get <" + g.Arg + ">... | -",
		Short:       g.Short,
		Annotations: g.Annotations,
		Long: templates.LongDesc(g.Long) + "\n\n" + templates.LongDesc(fmt.Sprintf(`
			Give the IDs as arguments, or give "-" to read them from stdin, one
			per line. When some IDs match no %s, the command prints the %s it
			found and exits 1.`, g.Noun, plural)),
		Example: g.Example,
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ids, err := ReadIDs(args, f.IOStreams.In, idsOf(g.Noun, g.IDs))
			if err != nil {
				return err
			}
			c, err := f.FalconClient()
			if err != nil {
				return err
			}
			found, err := g.Get(cmd.Context(), c, ids)
			if err != nil {
				return err
			}
			if err := output.NewPrinter(output.Format(out), g.Table, table.ToOutputTableOptions()).Print(f.IOStreams.Out, found); err != nil {
				return err
			}
			return NotFound(Missing(ids, found, g.ID), len(ids), g.Noun)
		},
	}
	AddOutputFlag(cmd, &out)
	AddTableFormattingFlags(cmd, &table, g.Table)
	return cmd
}

// DeleteCmd describes a delete command: one that deletes records by ID.
type DeleteCmd struct {
	// Arg, Noun, Plural, IDs, Short, Long, Example and Annotations are as
	// for GetCmd.
	Arg, Noun, Plural, IDs string
	Short, Long, Example   string
	Annotations            map[string]string
	// BatchSize is the most IDs one Delete call gets: the API's limit, or
	// falcon.MaxIDsPerRequest when it is 0.
	BatchSize int
	// Delete deletes the records with the given IDs.
	Delete func(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) error
}

// NewDeleteCmd returns the delete command that d describes. It takes one or
// more IDs as arguments, or "-" to read them from stdin, and is a write
// command: it asks for confirmation, and has --yes and --dry-run. It sends
// the IDs in batches, goes on after a batch fails, prints a row for each ID,
// and exits 1 when any failed.
func NewDeleteCmd(f *factory.Factory, d DeleteCmd) *cobra.Command {
	var (
		write WriteOptions
		out   string
		tbl   TableFormattingOptions
	)
	plural := pluralOf(d.Noun, d.Plural)
	// The ID column is Arg as the API field name: "account-id" is ACCOUNT_ID.
	header := strings.ToUpper(strings.ReplaceAll(d.Arg, "-", "_"))
	size := d.BatchSize
	if size <= 0 {
		size = falcon.MaxIDsPerRequest
	}
	table := ItemResultTable(header)
	cmd := &cobra.Command{
		Use:         "delete <" + d.Arg + ">... | -",
		Short:       d.Short,
		Annotations: d.Annotations,
		Long: templates.LongDesc(d.Long) + "\n\n" + templates.LongDesc(fmt.Sprintf(`
			Give the IDs as arguments, or give "-" to read them from stdin, one
			per line; IDs from stdin need --yes. The CLI deletes them in
			batches of %d and prints a row for each ID: deleted, or failed
			with the error. When any failed, it exits 1.`, size)),
		Example: d.Example,
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ids, err := ReadIDs(args, f.IOStreams.In, idsOf(d.Noun, d.IDs))
			if err != nil {
				return err
			}
			plan := Plan{Action: "delete " + Count(len(ids), d.Noun, plural), Fields: []PlanField{IDsField(ids)}}
			proceed, err := write.Begin(f.IOStreams, plan)
			if err != nil || !proceed {
				return err
			}
			c, err := f.FalconClient()
			if err != nil {
				return err
			}
			results := InBatches(cmd.Context(), ids, size, ResultDeleted, func(ctx context.Context, batch []string) error {
				return d.Delete(ctx, c, batch)
			})
			if err := PrintItems(f.IOStreams.Out, out, table, &tbl, results); err != nil {
				return err
			}
			return FailedItems(results, "deleted", d.Noun, plural)
		},
	}
	AddWriteFlags(cmd, &write)
	AddOutputFlag(cmd, &out)
	AddTableFormattingFlags(cmd, &tbl, table)
	return cmd
}

func idsOf(noun, ids string) string {
	if ids != "" {
		return ids
	}
	return noun + " IDs"
}

func pluralOf(noun, plural string) string {
	if plural != "" {
		return plural
	}
	if strings.HasSuffix(noun, "y") {
		return strings.TrimSuffix(noun, "y") + "ies"
	}
	return noun + "s"
}
