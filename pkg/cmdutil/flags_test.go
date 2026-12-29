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
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
)

func TestToOutputTableOptionsMaxColWidth(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		args           []string
		wantWidth      int
		wantNoTruncate bool
	}{
		{name: "default", args: nil, wantWidth: 50},
		{name: "explicit width", args: []string{"--max-col-width", "20"}, wantWidth: 20},
		{name: "zero is unlimited", args: []string{"--max-col-width", "0"}, wantWidth: 0},
		{name: "no-truncate wins", args: []string{"--no-truncate", "--max-col-width", "20"}, wantWidth: 0, wantNoTruncate: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var opts TableFormattingOptions
			cmd := &cobra.Command{Use: "x"}
			AddTableFormattingFlags(cmd, &opts, &output.TableDefinition{Headers: []string{"NAME", "ID"}, ID: "ID"})
			if err := cmd.ParseFlags(tt.args); err != nil {
				t.Fatalf("ParseFlags: %v", err)
			}
			got := opts.ToOutputTableOptions()
			if got.MaxColWidth != tt.wantWidth || got.NoTruncate != tt.wantNoTruncate {
				t.Errorf("got MaxColWidth=%d NoTruncate=%v, want %d/%v",
					got.MaxColWidth, got.NoTruncate, tt.wantWidth, tt.wantNoTruncate)
			}
		})
	}
}

// listFlags is what a list command's RunE sees after the flag hooks ran.
type listFlags struct {
	filter string
	paging ListPaging
	ran    bool
}

// newListCmd builds a command with the same flag helpers as the list
// commands, plus an inner PreRunE that the helpers must chain to.
func newListCmd(f *listFlags, innerPreRunErr error) *cobra.Command {
	cmd := &cobra.Command{
		Use:  "list",
		Args: cobra.NoArgs,
		PreRunE: func(*cobra.Command, []string) error {
			return innerPreRunErr
		},
		RunE: func(*cobra.Command, []string) error {
			f.ran = true
			return nil
		},
	}
	AddFilterFlag(cmd, &f.filter)
	AddListPagingFlags(cmd, &f.paging, func() int64 { return 30 })
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	return cmd
}

func TestListFlagHooks(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		args      []string
		wantErr   string
		wantLimit int64
	}{
		{name: "defaults", args: nil, wantLimit: 30},
		{name: "valid filter", args: []string{"--filter", "severity:'high'", "--limit", "5"}, wantLimit: 5},
		{name: "bare field is not FQL", args: []string{"--filter", "severity"}, wantErr: "invalid FQL filter"},
		{name: "all", args: []string{"--all"}, wantLimit: 0},
		{name: "all and limit are exclusive", args: []string{"--all", "--limit", "25"}, wantErr: "--all and --limit can't be used together"},
		{name: "offset is gone", args: []string{"--offset", "10"}, wantErr: "unknown flag: --offset"},
		{name: "max-results is gone", args: []string{"--all", "--max-results", "500"}, wantErr: "unknown flag: --max-results"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var f listFlags
			cmd := newListCmd(&f, nil)
			cmd.SetArgs(tt.args)

			err := cmd.Execute()

			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Execute() error = %v, want it to contain %q", err, tt.wantErr)
				}
				if f.ran {
					t.Error("RunE ran after a flag error, so the request would reach the API")
				}
				return
			}
			if err != nil {
				t.Fatalf("Execute() error = %v", err)
			}
			if f.paging.Limit != tt.wantLimit {
				t.Errorf("limit = %d, want %d", f.paging.Limit, tt.wantLimit)
			}
		})
	}
}

// TestListFlagHooks_ChainPreRunE checks that the helpers keep a command's own
// PreRunE, which commands use for their own validation.
func TestListFlagHooks_ChainPreRunE(t *testing.T) {
	t.Parallel()
	var f listFlags
	cmd := newListCmd(&f, errInner)
	cmd.SetArgs([]string{"--all"})

	if err := cmd.Execute(); !errors.Is(err, errInner) {
		t.Fatalf("Execute() error = %v, want the inner PreRunE error", err)
	}
	if f.ran {
		t.Error("RunE ran although PreRunE failed")
	}
}

var errInner = errors.New("inner pre-run failed")

// newColumnsCmd builds a command with the column flag helpers and the
// columns NAME, REGION and DEVICE_ID.
func newColumnsCmd(ran *bool) *cobra.Command {
	cmd := &cobra.Command{
		Use:  "list",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			*ran = true
			return nil
		},
	}
	cols := &output.TableDefinition{Headers: []string{"NAME", "REGION", "DEVICE_ID"}, ID: "DEVICE_ID"}
	AddTableFormattingFlags(cmd, &TableFormattingOptions{}, cols)
	AddClientFilterFlags(cmd, &ClientFilterOptions{}, cols)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	return cmd
}

// TestColumnFlags checks that --columns and --sort-by accept the command's
// columns in any case and reject any other name before RunE, so a typo
// never reaches the API.
func TestColumnFlags(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "no flags", args: nil},
		{name: "known columns, any case", args: []string{"--columns", "Device_ID, name"}},
		{name: "known sort, descending", args: []string{"--sort-by", "-REGION"}},
		{name: "unknown column", args: []string{"--columns", "id"}, wantErr: "--columns id: unknown column id (valid columns: name, region, device_id)"},
		{name: "one unknown column", args: []string{"--columns", "name,bogus"}, wantErr: "--columns name,bogus: unknown column bogus (valid columns: name, region, device_id)"},
		{name: "unknown sort", args: []string{"--sort-by", "-id"}, wantErr: "--sort-by -id: unknown column id (valid columns: name, region, device_id)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var ran bool
			cmd := newColumnsCmd(&ran)
			cmd.SetArgs(tt.args)
			err := cmd.Execute()
			if tt.wantErr == "" {
				if err != nil || !ran {
					t.Fatalf("Execute() = %v, ran = %v; want success", err, ran)
				}
				return
			}
			var fe *FlagError
			if err == nil || err.Error() != tt.wantErr || !errors.As(err, &fe) || !errors.Is(err, output.ErrUnknownColumns) {
				t.Fatalf("Execute() error = %v, want FlagError %q that matches ErrUnknownColumns", err, tt.wantErr)
			}
			if ran {
				t.Error("RunE ran after a column error")
			}
		})
	}
}

func TestColumnFlags_Completion(t *testing.T) {
	t.Parallel()
	var ran bool
	cmd := newColumnsCmd(&ran)

	tests := []struct {
		flag, toComplete string
		want             []string
	}{
		{"columns", "", []string{"name", "region", "device_id"}},
		{"columns", "RE", []string{"region"}},
		{"columns", "name,", []string{"name,region", "name,device_id"}},
		{"columns", "name,d", []string{"name,device_id"}},
		{"sort-by", "", []string{"name", "region", "device_id"}},
		{"sort-by", "-d", []string{"-device_id"}},
	}
	for _, tt := range tests {
		complete, ok := cmd.GetFlagCompletionFunc(tt.flag)
		if !ok {
			t.Fatalf("--%s has no completion", tt.flag)
		}
		got, _ := complete(cmd, nil, tt.toComplete)
		if strings.Join(got, " ") != strings.Join(tt.want, " ") {
			t.Errorf("complete --%s %q = %q, want %q", tt.flag, tt.toComplete, got, tt.want)
		}
	}
}

func TestColumnFlags_HelpAndAnnotation(t *testing.T) {
	t.Parallel()
	var ran bool
	cmd := newColumnsCmd(&ran)
	if got, want := cmd.Flags().Lookup("columns").Usage, "Columns to show, comma separated: name, region, device_id"; got != want {
		t.Errorf("--columns help = %q, want %q", got, want)
	}
	if got := cmd.Annotations[AnnotationColumns]; got != "NAME,REGION,DEVICE_ID" {
		t.Errorf("columns annotation = %q", got)
	}
	if got := cmd.Annotations[AnnotationIDColumn]; got != "DEVICE_ID" {
		t.Errorf("ID column annotation = %q", got)
	}
}

func TestColumnFlags_LongLists(t *testing.T) {
	t.Parallel()
	cols := make([]string, MaxColumnsInHelp+1)
	for i := range cols {
		cols[i] = fmt.Sprintf("C%d", i)
	}
	cmd := &cobra.Command{Use: "list"}
	AddTableFormattingFlags(cmd, &TableFormattingOptions{}, &output.TableDefinition{Headers: cols})
	if got := cmd.Flags().Lookup("columns").Usage; strings.Contains(got, "c0") || !strings.Contains(got, "see Columns") {
		t.Errorf("--columns help = %q, want a pointer to the Columns section", got)
	}
	if got, want := ColumnsHelp(ColumnGroup{"Always", []string{"NAME", "ID"}}, ColumnGroup{"--product x", []string{"HOST"}}),
		"\n\nColumns (for --columns and --sort-by):\n  Always: name, id\n  --product x: host"; got != want {
		t.Errorf("ColumnsHelp() = %q, want %q", got, want)
	}
}

func TestSortExample(t *testing.T) {
	t.Parallel()
	for cols, want := range map[string]string{
		"DEVICE_ID,HOSTNAME,ID": "hostname",
		"NAME,ID":               "name",
		"ID,CHILD_CID":          "id",
	} {
		if got := sortExample(strings.Split(cols, ",")); got != want {
			t.Errorf("sortExample(%s) = %q, want %q", cols, got, want)
		}
	}
}
