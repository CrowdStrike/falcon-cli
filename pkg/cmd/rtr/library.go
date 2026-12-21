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

package rtr

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	falconrtr "github.com/crowdstrike/falcon-cli/pkg/falcon/rtr"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// libraryKind describes one of the RTR file libraries: custom scripts or
// put-files.
type libraryKind struct {
	// noun is the plural name used in help and messages.
	noun string
	list func(ctx context.Context, c *client.CrowdStrikeAPISpecification, opts *libraryListOptions) ([]*falconrtr.LibraryFile, error)
	get  func(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*falconrtr.LibraryFile, error)
}

var scriptsKind = libraryKind{
	noun: "scripts",
	list: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, opts *libraryListOptions) ([]*falconrtr.LibraryFile, error) {
		return falconrtr.ListScripts(ctx, c, falconrtr.ScriptsParams{
			LibraryParams:  falconrtr.LibraryParams{Filter: opts.Filter, Sort: opts.Sort},
			IncludePrivate: opts.IncludePrivate,
		})
	},
	get: falconrtr.GetScripts,
}

var putFilesKind = libraryKind{
	noun: "put-files",
	list: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, opts *libraryListOptions) ([]*falconrtr.LibraryFile, error) {
		return falconrtr.ListPutFiles(ctx, c, falconrtr.LibraryParams{Filter: opts.Filter, Sort: opts.Sort})
	},
	get: falconrtr.GetPutFiles,
}

// libraryScope is the API scope every scripts and put-files command needs,
// even to read: the API has no read-only scope for the RTR file library.
const libraryScope = "Real time response (admin): Write"

// libraryScopeNote explains libraryScope in the scripts and put-files help.
const libraryScopeNote = "Even reading the library needs the " + libraryScope +
	" API scope, because the API has no read-only scope for it."

// NewCmdScripts represents the rtr scripts command group.
func NewCmdScripts(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "scripts",
		Short:       "View custom Real Time Response scripts",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Real time response (admin): Write"},
		Long: templates.LongDesc(`
			View the custom scripts in the RTR library, which runscript -CloudFile runs.`) +
			"\n\n" + libraryScopeNote,
	}
	cmd.AddCommand(
		newCmdLibraryList(f, scriptsKind, templates.Examples(`
			# List public and group scripts
			falcon rtr scripts list

			# Include private scripts, which may belong to other users
			falcon rtr scripts list --include-private

			# List Windows scripts as JSON
			falcon rtr scripts list --filter "platform:'windows'" --output json
		`)),
		newCmdLibraryGet(f, scriptsKind, templates.Examples(`
			# Describe a script
			falcon rtr scripts get <script-id>

			# Print a script's content
			falcon rtr scripts get <script-id> --show-content --output json
		`)),
	)
	return cmd
}

// NewCmdPutFiles represents the rtr put-files command group.
func NewCmdPutFiles(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "put-files",
		Short:       "View Real Time Response put-files",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Real time response (admin): Write"},
		Long: templates.LongDesc(`
			View the files in the RTR library that the put command copies to hosts.
			Only metadata is shown; file contents are never downloaded.`) +
			"\n\n" + libraryScopeNote,
	}
	cmd.AddCommand(
		newCmdLibraryList(f, putFilesKind, templates.Examples(`
			# List put-files
			falcon rtr put-files list

			# Find a put-file by SHA-256
			falcon rtr put-files list --filter "sha256:'<sha256>'"
		`)),
		newCmdLibraryGet(f, putFilesKind, templates.Examples(`
			# Describe a put-file
			falcon rtr put-files get <put-file-id>
		`)),
	)
	return cmd
}

type libraryListOptions struct {
	Factory *factory.Factory

	Filter         string
	Sort           string
	IncludePrivate bool
	Output         string
	Table          cmdutil.TableFormattingOptions
	Client         cmdutil.ClientFilterOptions
}

func newCmdLibraryList(f *factory.Factory, kind libraryKind, example string) *cobra.Command {
	opts := &libraryListOptions{Factory: f}

	long := fmt.Sprintf(`
		List every RTR %s that matches --filter. Names can repeat, so use the
		ID to refer to one. The list is sorted oldest first unless --sort is given.`, kind.noun)
	if kind.noun == scriptsKind.noun {
		long += `

		Private scripts are left out unless you pass --include-private. They
		include the private scripts of other users, so share the output with care.
		A --filter that names permission_type selects scripts by it instead.`
	}

	cmd := &cobra.Command{
		Use:         "list",
		Short:       "List RTR " + kind.noun,
		Annotations: map[string]string{cmdutil.AnnotationScopes: libraryScope},
		Long:        templates.LongDesc(long),
		Example:     example,
		Args:        cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runLibraryList(cmd.Context(), kind, opts)
		},
	}

	cmdutil.AddFilterFlag(cmd, &opts.Filter)
	cmd.Flags().StringVar(&opts.Sort, "sort", "", "Sort expression (e.g. \"name|asc\" or \"created_timestamp|desc\")")
	if kind.noun == scriptsKind.noun {
		cmd.Flags().BoolVar(&opts.IncludePrivate, "include-private", false, "Also list private scripts, including other users'")
	}
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	cmdutil.AddClientFilterFlags(cmd, &opts.Client)
	return cmd
}

func runLibraryList(ctx context.Context, kind libraryKind, opts *libraryListOptions) error {
	if err := cmdutil.ValidateFQLFilter(opts.Filter); err != nil {
		return err
	}
	c, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}
	files, err := kind.list(ctx, c, opts)
	if err != nil {
		return err
	}
	files = output.FilterAndSort(files, libraryTableDef, opts.Client.ToFilterOptions())
	printer := output.NewPrinter(output.Format(opts.Output), libraryTableDef, opts.Table.ToOutputTableOptions())
	return printer.Print(opts.Factory.IOStreams.Out, files)
}

type libraryGetOptions struct {
	Factory *factory.Factory

	IDs         []string
	ShowContent bool
	Output      string
	Table       cmdutil.TableFormattingOptions
}

func newCmdLibraryGet(f *factory.Factory, kind libraryKind, example string) *cobra.Command {
	opts := &libraryGetOptions{Factory: f}
	singular := strings.TrimSuffix(kind.noun, "s")

	long := fmt.Sprintf(`
		Get RTR %s by ID. The command prints the %s it found. If any ID
		matched nothing, it then fails and names those IDs.`, kind.noun, kind.noun)
	if kind.noun == scriptsKind.noun {
		long += `

		Script content is left out unless you pass --show-content, because
		scripts can hold credentials. Content appears only in json, jsonl and
		toon output.`
	}

	cmd := &cobra.Command{
		Use:         "get <" + singular + "-id>...",
		Short:       "Describe RTR " + kind.noun + " by ID",
		Annotations: map[string]string{cmdutil.AnnotationScopes: libraryScope},
		Long:        templates.LongDesc(long),
		Example:     example,
		Args:        cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.IDs = args
			return runLibraryGet(cmd.Context(), kind, opts)
		},
	}

	if kind.noun == scriptsKind.noun {
		cmd.Flags().BoolVar(&opts.ShowContent, "show-content", false, "Include the script content (json, jsonl and toon output)")
	}
	cmdutil.AddOutputFlag(cmd, &opts.Output)
	cmdutil.AddTableFormattingFlags(cmd, &opts.Table)
	return cmd
}

func runLibraryGet(ctx context.Context, kind libraryKind, opts *libraryGetOptions) error {
	ids := uniqueIDs(opts.IDs)
	if len(ids) == 0 {
		return errors.New("at least one non-empty ID is required")
	}
	c, err := opts.Factory.FalconClient()
	if err != nil {
		return err
	}
	files, err := kind.get(ctx, c, ids)
	if err != nil {
		return err
	}
	if !opts.ShowContent {
		for _, f := range files {
			f.Content = ""
		}
	}

	printer := output.NewPrinter(output.Format(opts.Output), libraryTableDef, opts.Table.ToOutputTableOptions())
	if err := printer.Print(opts.Factory.IOStreams.Out, files); err != nil {
		return err
	}

	found := make(map[string]bool, len(files))
	for _, f := range files {
		found[f.ID] = true
	}
	var missing []string
	for _, id := range ids {
		if !found[id] {
			missing = append(missing, id)
		}
	}
	return cmdutil.NotFound(missing, len(ids), strings.TrimSuffix(kind.noun, "s"))
}

var libraryTableDef = &output.TableDefinition{
	Headers: []string{"ID", "NAME", "PLATFORM", "PERMISSION", "SIZE", "CREATED_BY", "MODIFIED"},
	RowFunc: func(item any) []string {
		f, ok := item.(*falconrtr.LibraryFile)
		if !ok || f == nil {
			return []string{"", "", "", "", "", "", ""}
		}
		size := ""
		if f.Size != nil {
			size = strconv.FormatInt(*f.Size, 10)
		}
		return []string{
			f.ID,
			f.Name,
			strings.Join(f.Platform, ","),
			f.PermissionType,
			size,
			f.CreatedBy,
			cmdutil.FormatDate(&f.ModifiedTimestamp),
		}
	},
}

// uniqueIDs trims IDs, drops empty ones and removes duplicates, keeping
// their order.
func uniqueIDs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	var out []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}
