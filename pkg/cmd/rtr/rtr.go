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

// Package rtr implements the falcon rtr commands for Real Time Response.
package rtr

import (
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewRTRCmd represents the rtr command group.
func NewRTRCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rtr",
		Short: "Run Real Time Response commands on hosts",
		Annotations: map[string]string{
			cmdutil.AnnotationScopes: "Hosts: Read (with --filter)\n" +
				"Real time response: Read\n" +
				"Real time response: Write (with --level active-responder)\n" +
				"Real time response (admin): Write\n" +
				"Real time response audit: Read",
		},
		Long: templates.LongDesc(`
			Run Real Time Response (RTR) commands on hosts, view RTR sessions and
			the RTR audit log, and view the scripts and put-files in the RTR library.

			RTR access is powerful: even read-only RTR can read any file or registry
			key on a host. Grant the API client only the RTR scope it needs.`),
		Example: templates.Examples(`
			# Run a read-only command on one host
			falcon rtr run --host <device-id> --command "ps"

			# List your RTR sessions
			falcon rtr sessions list

			# List every user's RTR sessions from the last day
			falcon rtr audit list --filter "created_at:>'now-1d'"
		`),
	}

	cmd.AddCommand(
		NewCmdRun(f),
		NewCmdSessions(f),
		NewCmdAudit(f),
		NewCmdScripts(f),
		NewCmdPutFiles(f),
	)
	return cmd
}
