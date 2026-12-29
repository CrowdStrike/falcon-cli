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

// Package maintenancetoken implements the falcon maintenance-token commands,
// which reveal sensor maintenance (uninstall) tokens.
package maintenancetoken

import (
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewMaintenanceTokenCmd represents the maintenance-token command group.
func NewMaintenanceTokenCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "maintenance-token",
		Short: "Reveal sensor maintenance (uninstall) tokens",
		Annotations: cmdutil.Annotations(
			falcon.ScopeHostsRead.With("--filter"),
			falcon.ScopeSensorUpdatePoliciesWrite,
		),
		Long: templates.LongDesc(`
            Reveal Falcon sensor maintenance tokens. A maintenance token is
            needed to uninstall, upgrade, or downgrade a sensor that has
            uninstall and maintenance protection enabled.

            Every reveal is recorded in the Falcon audit log with the
            message passed in --audit-message.`),
		Example: templates.Examples(`
            # Reveal the maintenance token for one host
            falcon maintenance-token get --device-id <aid> --audit-message "INC-1234 sensor reinstall"

            # Reveal the bulk maintenance token
            falcon maintenance-token get --bulk --audit-message "CHG-42 fleet upgrade"
        `),
	}

	cmd.AddCommand(NewCmdGet(f))
	return cmd
}
