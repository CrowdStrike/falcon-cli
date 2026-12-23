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

// Package flightcontrol implements the falcon flight-control commands, which
// list and describe the child CIDs of a Falcon Flight Control (MSSP) parent
// CID.
package flightcontrol

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/config"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewFlightControlCmd represents the flight-control command group.
func NewFlightControlCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "flight-control <command>",
		Short:       "List and describe Flight Control (MSSP) child CIDs",
		Annotations: cmdutil.Annotations(falcon.ScopeFlightControlRead),
		Long: templates.LongDesc(`
			List and describe the Falcon Flight Control (MSSP) child CIDs that
			the parent-CID API client can access.

			To run any other command against a child CID, pass its CID with
			--member-cid or FALCON_MEMBER_CID. These commands always
			authenticate as the parent CID and ignore the member CID, so they
			work even when it is wrong.
		`),
		Example: templates.Examples(`
			# List the child CIDs this API client can access
			falcon flight-control list

			# Describe one child CID
			falcon flight-control get 0123456789abcdef0123456789abcdef

			# Run a command against that child CID
			falcon hosts list --member-cid 0123456789abcdef0123456789abcdef
		`),
	}

	cmd.AddCommand(NewCmdList(f), NewCmdGet(f))
	return cmd
}

var tableDef = &output.TableDefinition{
	Headers: []string{"CID", "NAME", "STATUS", "CHECKSUM", "PARENT_CID", "DOMAINS"},
	RowFunc: func(item any) []string {
		c, ok := item.(*models.DomainChildLink)
		if !ok || c == nil {
			return []string{"", "", "", "", "", ""}
		}
		return []string{
			falcon.Deref(c.ChildCid),
			c.Name,
			c.Status,
			falcon.Deref(c.Checksum),
			falcon.Deref(c.ChildOf),
			strings.Join(c.Domains, ","),
		}
	},
}

// readCIDs returns the CIDs given as args, or read one per line from in when
// args is just "-". "-" with other args is an error. Each CID is normalized
// as for --member-cid, and blanks and duplicates are dropped; the order is
// kept. A value that is not a CID is an error that names every such value,
// because GetChildrenV2 rejects the whole request for one of them.
func readCIDs(args []string, in io.Reader) ([]string, error) {
	raw := args
	if len(args) == 1 && args[0] == "-" {
		raw = nil
		sc := bufio.NewScanner(in)
		for sc.Scan() {
			raw = append(raw, sc.Text())
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("read CIDs from stdin: %w", err)
		}
	} else if slices.Contains(args, "-") {
		return nil, errors.New(`"-" reads CIDs from stdin and can't be combined with CID arguments`)
	}

	seen := make(map[string]bool, len(raw))
	cids := make([]string, 0, len(raw))
	var invalid []string
	for _, r := range raw {
		cid := config.NormalizeCID(r)
		if cid == "" || seen[cid] {
			continue
		}
		seen[cid] = true
		if !config.IsCID(cid) {
			invalid = append(invalid, strings.TrimSpace(r))
			continue
		}
		cids = append(cids, cid)
	}
	if len(invalid) > 0 {
		return nil, fmt.Errorf("not a CID (want 32 hex digits, optionally with a -XX checksum): %s",
			strings.Join(invalid, ", "))
	}
	if len(cids) == 0 {
		return nil, errors.New("at least one non-empty CID is required")
	}
	return cids, nil
}
