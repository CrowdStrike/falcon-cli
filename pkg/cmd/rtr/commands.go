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
	"fmt"
	"slices"
	"strings"

	falconrtr "github.com/crowdstrike/falcon-cli/pkg/falcon/rtr"
)

// level is an RTR permission level. Each level has its own batch endpoint and
// API scope, and each level accepts every command of the levels below it.
type level = falconrtr.Level

const (
	levelReadOnly        = falconrtr.LevelReadOnly
	levelActiveResponder = falconrtr.LevelActiveResponder
	levelAdmin           = falconrtr.LevelAdmin
)

// parseLevel converts a --level flag value into a level.
func parseLevel(s string) (level, error) {
	want := strings.ToLower(strings.TrimSpace(s))
	for _, l := range falconrtr.Levels {
		if l.String() == want {
			return l, nil
		}
	}
	return 0, fmt.Errorf("invalid --level %q: must be one of read-only, active-responder, admin", s)
}

// commandRule gives the lowest level that can run a base command. When the
// level depends on the first argument (for example "reg query" is read-only
// but "reg set" is not), byArg holds the levels for those arguments and min
// is the level for any other argument.
type commandRule struct {
	min   level
	byArg map[string]level
}

// commandRules lists the RTR base commands this CLI can send through the
// batch endpoints, with the lowest level each one needs. The levels follow
// the Falcon RTR role definitions (Read Only Analyst, Active Responder,
// Administrator).
var commandRules = map[string]commandRule{
	// Read Only Analyst
	"cat":      {min: levelReadOnly},
	"cd":       {min: levelReadOnly},
	"clear":    {min: levelReadOnly},
	"csrutil":  {min: levelReadOnly},
	"env":      {min: levelReadOnly},
	"eventlog": {min: levelReadOnly},
	"filehash": {min: levelReadOnly},
	"getsid":   {min: levelReadOnly},
	"help":     {min: levelReadOnly},
	"history":  {min: levelReadOnly},
	"ifconfig": {min: levelReadOnly},
	"ipconfig": {min: levelReadOnly},
	"ls":       {min: levelReadOnly},
	"mount":    {min: levelReadOnly},
	"netstat":  {min: levelReadOnly},
	"ps":       {min: levelReadOnly},
	"pwd":      {min: levelReadOnly},
	"users":    {min: levelReadOnly},
	"reg": {
		min:   levelActiveResponder,
		byArg: map[string]level{"query": levelReadOnly},
	},

	// Active Responder
	"cp":       {min: levelActiveResponder},
	"encrypt":  {min: levelActiveResponder},
	"kill":     {min: levelActiveResponder},
	"map":      {min: levelActiveResponder},
	"memdump":  {min: levelActiveResponder},
	"mkdir":    {min: levelActiveResponder},
	"mv":       {min: levelActiveResponder},
	"restart":  {min: levelActiveResponder},
	"rm":       {min: levelActiveResponder},
	"rmdir":    {min: levelActiveResponder},
	"shutdown": {min: levelActiveResponder},
	"tar":      {min: levelActiveResponder},
	"umount":   {min: levelActiveResponder},
	"unmap":    {min: levelActiveResponder},
	"update":   {min: levelActiveResponder},
	"xmemdump": {min: levelActiveResponder},
	"zip":      {min: levelActiveResponder},
	// runscript with a cloud script needs Active Responder; inline (-Raw) and
	// on-host (-HostPath) scripts need Administrator.
	"runscript": {
		min:   levelAdmin,
		byArg: map[string]level{"-CloudFile": levelActiveResponder},
	},

	// Administrator
	"cswindiag":    {min: levelAdmin},
	"falconscript": {min: levelAdmin},
	"put":          {min: levelAdmin},
	"put-and-run":  {min: levelAdmin},
	"run":          {min: levelAdmin},
}

// unsupportedCommands are valid RTR commands that need a workflow other than
// a single batch command call.
var unsupportedCommands = map[string]string{
	"get": "\"get\" needs the batch get-file workflow, which this command does not support yet",
}

// rtrCommand is a parsed --command value.
type rtrCommand struct {
	// Base is the lowercased first word, sent as base_command.
	Base string
	// CommandString is the full trimmed command, sent as command_string.
	CommandString string
	// MinLevel is the lowest level that can run the command.
	MinLevel level
}

// parseCommand splits a command string into its base command and works out
// the lowest level that can run it.
func parseCommand(s string) (rtrCommand, error) {
	commandString := strings.TrimSpace(s)
	fields := strings.Fields(commandString)
	if len(fields) == 0 {
		return rtrCommand{}, fmt.Errorf("--command must not be empty")
	}

	base := strings.ToLower(fields[0])
	if reason, ok := unsupportedCommands[base]; ok {
		return rtrCommand{}, fmt.Errorf("unsupported RTR command: %s", reason)
	}
	rule, ok := commandRules[base]
	if !ok {
		return rtrCommand{}, fmt.Errorf("unknown RTR command %q (see 'falcon rtr run --help' for supported commands)", fields[0])
	}

	minLevel := rule.min
	if len(fields) > 1 {
		// Arguments such as -CloudFile="name" carry their value after "=".
		arg, _, _ := strings.Cut(fields[1], "=")
		for name, l := range rule.byArg {
			if strings.EqualFold(name, arg) {
				minLevel = l
			}
		}
	}

	return rtrCommand{Base: base, CommandString: commandString, MinLevel: minLevel}, nil
}

// checkLevel reports an error when the command needs a higher level than the
// one selected with --level.
func checkLevel(c rtrCommand, selected level) error {
	if selected >= c.MinLevel {
		return nil
	}
	return fmt.Errorf("RTR command %q requires --level %s or higher (selected: %s)", c.Base, c.MinLevel, selected)
}

// commandsHelp lists the supported base commands by the lowest level that
// runs them, for the command help text.
func commandsHelp() string {
	byLevel := map[level][]string{}
	for name, rule := range commandRules {
		byLevel[rule.min] = append(byLevel[rule.min], name)
		for arg, l := range rule.byArg {
			if l != rule.min {
				byLevel[l] = append(byLevel[l], name+" "+arg)
			}
		}
	}

	var b strings.Builder
	b.WriteString("Supported commands by lowest --level:\n")
	for _, l := range falconrtr.Levels {
		names := byLevel[l]
		slices.Sort(names)
		fmt.Fprintf(&b, "  %-17s %s\n", l.String()+":", strings.Join(names, ", "))
	}
	return b.String()
}
