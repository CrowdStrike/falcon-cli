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

// Package hosts implements the "falcon hosts" command group for querying
// Falcon sensor hosts (devices) and managing their network containment.
package hosts

import (
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewHostsCmd represents the hosts command group.
func NewHostsCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hosts",
		Short: "Query and contain Falcon sensor hosts",
		Annotations: cmdutil.Annotations(
			falcon.ScopeHostsRead,
			falcon.ScopeHostsWrite,
		),
		Long: templates.LongDesc(`Query, describe and network contain hosts (devices) running the Falcon sensor.`),
		Example: templates.Examples(`
            # List hosts
            falcon hosts list

            # List Windows hosts that are online
            falcon hosts list --filter "platform_name:'Windows'+status:'normal'"

            # Describe specific hosts
            falcon hosts get <device-id> <device-id>

            # Network contain a host, then lift containment
            falcon hosts contain <device-id>
            falcon hosts uncontain <device-id>
        `),
	}

	cmd.AddCommand(
		NewCmdList(f),
		NewCmdGet(f),
		NewCmdContain(f),
		NewCmdUncontain(f),
	)
	return cmd
}
