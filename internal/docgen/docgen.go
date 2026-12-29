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

// Docgen writes the command reference into the directory given as its
// argument, from the command tree: one page per top-level command, and an
// index. Each page has a generated block between two HTML comment markers.
// Text before and after the block is hand-written and kept when the page is
// generated again. go generate runs it; see make docs.
package main

//go:generate go run . ../../docs/commands

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmd/root"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const (
	beginPrefix = "<!-- BEGIN GENERATED"
	beginMarker = beginPrefix + ": edit the command help in pkg/cmd, then run `make docs` -->"
	endMarker   = "<!-- END GENERATED -->"
	indexPage   = "README.md"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: docgen <dir>")
		os.Exit(1)
	}
	cmd := root.NewCmdRoot(factory.New("docs"), "docs")
	if err := Generate(cmd, os.Args[1]); err != nil {
		slog.Error("generate the command reference", "error", err)
		os.Exit(1)
	}
}

// Generate writes the command reference for rootCmd into dir. It replaces the
// generated block of each page and keeps the hand-written text around it. A
// page for a command that no longer exists is deleted if it has no
// hand-written text; otherwise Generate returns an error, so the text is not
// lost.
func Generate(rootCmd *cobra.Command, dir string) error {
	pages := map[string]string{indexPage: index(rootCmd)}
	for _, c := range topLevel(rootCmd) {
		pages[c.Name()+".md"] = page(c)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil { //nolint:gosec // G703: dir comes from the go:generate line.
		return err
	}
	for name, body := range pages {
		if err := writePage(filepath.Join(dir, name), body); err != nil {
			return err
		}
	}
	return removeStale(dir, pages)
}

func topLevel(rootCmd *cobra.Command) []*cobra.Command {
	var out []*cobra.Command
	for _, c := range rootCmd.Commands() {
		if c.IsAvailableCommand() && c.Name() != "help" && c.Name() != "completion" {
			out = append(out, c)
		}
	}
	return out
}

// subcommands returns every available command under c, depth first.
func subcommands(c *cobra.Command) []*cobra.Command {
	var out []*cobra.Command
	for _, s := range c.Commands() {
		if !s.IsAvailableCommand() || s.Name() == "help" {
			continue
		}
		out = append(out, s)
		out = append(out, subcommands(s)...)
	}
	return out
}

func index(rootCmd *cobra.Command) string {
	var b strings.Builder
	b.WriteString("# Command reference\n\n")
	b.WriteString(fence("", rootCmd.Use) + "\n")
	b.WriteString("Each page below is also in the terminal: `falcon <command> --help`.\n")

	type section struct{ id, title string }
	sections := make([]section, 0, len(rootCmd.Groups())+1)
	for _, g := range rootCmd.Groups() {
		sections = append(sections, section{g.ID, strings.TrimSuffix(g.Title, ":")})
	}
	sections = append(sections, section{"", "Additional Commands"})
	for _, s := range sections {
		var rows []string
		for _, c := range topLevel(rootCmd) {
			if c.GroupID == s.id {
				rows = append(rows, fmt.Sprintf("| [`%s`](%s.md) | %s |", c.CommandPath(), c.Name(), cell(text(c.Short))))
			}
		}
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n## %s\n\n| Command | Description |\n|---------|-------------|\n%s\n", s.title, strings.Join(rows, "\n"))
	}

	b.WriteString("\n## Global flags\n\nEvery command takes these flags.\n\n")
	b.WriteString(flagTable(rootCmd.PersistentFlags()))
	return b.String()
}

func page(top *cobra.Command) string {
	var b strings.Builder
	section(&b, top, "#")

	subs := subcommands(top)
	if len(subs) > 0 {
		b.WriteString("## Commands\n\n| Command | Description |\n|---------|-------------|\n")
		for _, c := range subs {
			fmt.Fprintf(&b, "| [`%s`](#%s) | %s |\n", c.CommandPath(), anchor(c), cell(text(c.Short)))
		}
		b.WriteString("\n")
	}
	b.WriteString("All commands also take the [global flags](README.md#global-flags).\n\n")
	for _, c := range subs {
		section(&b, c, "##")
	}
	return b.String()
}

// anchor is the fragment GitHub gives the heading section writes for c.
func anchor(c *cobra.Command) string {
	return strings.ReplaceAll(c.CommandPath(), " ", "-")
}

func section(b *strings.Builder, c *cobra.Command, heading string) {
	fmt.Fprintf(b, "%s %s\n\n", heading, c.CommandPath())
	if c.Long != "" {
		b.WriteString(LongToMarkdown(c.Long))
	} else {
		b.WriteString(text(c.Short))
	}
	b.WriteString("\n\n")

	if c.Runnable() && !cmdutil.IsGroup(c) {
		b.WriteString(fence("", c.UseLine()) + "\n")
	}
	if len(c.Aliases) > 0 {
		fmt.Fprintf(b, "Aliases: `%s`\n\n", strings.Join(c.Aliases, "`, `"))
	}
	if c.Annotations[cmdutil.AnnotationWrite] == "true" {
		b.WriteString("> [!IMPORTANT]\n> This command changes tenant state. It asks for confirmation first; " +
			"`--yes` skips the prompt and `--dry-run` shows the change without making it. " +
			"See [Write commands](../guides/write-commands.md).\n\n")
	}
	if scopes := c.Annotations[cmdutil.AnnotationScopes]; scopes != "" {
		b.WriteString("**Required API scopes**\n\n")
		for _, s := range strings.Split(scopes, "\n") {
			fmt.Fprintf(b, "- %s\n", text(s))
		}
		b.WriteString("\n")
	}
	if example := dedent(c.Example); example != "" {
		b.WriteString("**Examples**\n\n" + fence("bash", example) + "\n")
	}
	if c.Runnable() && !cmdutil.IsGroup(c) {
		if t := flagTable(c.LocalFlags()); t != "" {
			b.WriteString("**Flags**\n\n" + t + "\n")
		}
	}
}

// flagTable renders the visible flags of fs as a markdown table, or "" when
// there are none. --help is left out: every command has it.
func flagTable(fs *pflag.FlagSet) string {
	var rows []string
	fs.VisitAll(func(f *pflag.Flag) {
		if f.Hidden || f.Name == "help" {
			return
		}
		name := "--" + f.Name
		if f.Shorthand != "" {
			name = "-" + f.Shorthand + ", " + name
		}
		// UnquoteUsage strips the backticks pflag reads as a value name from
		// the usage; the type column shows the flag's real type.
		_, usage := pflag.UnquoteUsage(f)
		if cmdutil.IsRequiredFlag(f) {
			usage += " (required)"
		}
		typ := f.Value.Type()
		def := ""
		if !slices.Contains([]string{"", "false", "[]", "0"}, f.DefValue) {
			def = "`" + cell(f.DefValue) + "`"
		}
		rows = append(rows, fmt.Sprintf("| `%s` | %s | %s | %s |", name, typ, def, cell(text(usage))))
	})
	if len(rows) == 0 {
		return ""
	}
	return "| Flag | Type | Default | Description |\n|------|------|---------|-------------|\n" + strings.Join(rows, "\n") + "\n"
}

// LongToMarkdown turns a help description, as templates.LongDesc formats it
// for the terminal, back into markdown: paragraphs lose the space LongDesc
// adds, "*" bullets become list items, and lines indented by two spaces become
// a code block.
func LongToMarkdown(s string) string {
	var out []string
	var block []string
	inBlock := false
	closeBlock := func() {
		if inBlock {
			out = append(out, "", fence("text", strings.Join(block, "\n")), "")
			block, inBlock = nil, false
		}
	}
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "":
			closeBlock()
			out = append(out, "")
		case strings.HasPrefix(line, "  * "):
			closeBlock()
			out = append(out, "- "+text(strings.TrimSpace(strings.TrimPrefix(trimmed, "*"))))
		case strings.HasPrefix(line, "  "):
			inBlock = true
			block = append(block, strings.TrimRight(line[2:], " "))
		default:
			closeBlock()
			out = append(out, text(strings.TrimPrefix(line, " ")))
		}
	}
	closeBlock()

	// Collapse runs of blank lines.
	md := strings.Join(out, "\n")
	for strings.Contains(md, "\n\n\n") {
		md = strings.ReplaceAll(md, "\n\n\n", "\n\n")
	}
	return strings.TrimSpace(md)
}

// fence returns body as a fenced code block, with a fence longer than any
// run of backticks in body so that the body can't close it.
func fence(lang, body string) string {
	longest, run := 0, 0
	for _, r := range body {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	f := strings.Repeat("`", max(3, longest+1))
	return f + lang + "\n" + body + "\n" + f + "\n"
}

// text escapes help text for markdown prose, where GitHub would read
// "<device-id>" as an HTML tag and hide it.
func text(s string) string {
	return strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(s)
}

// cell escapes a value for a markdown table cell.
func cell(s string) string {
	return strings.ReplaceAll(s, "|", `\|`)
}

// dedent removes the indentation that templates.Examples adds, and trailing
// spaces. It returns "" when s has no text.
func dedent(s string) string {
	lines := strings.Split(strings.Trim(s, "\n"), "\n")
	indent := -1
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		n := len(l) - len(strings.TrimLeft(l, " "))
		if indent < 0 || n < indent {
			indent = n
		}
	}
	if indent < 0 {
		return ""
	}
	for i, l := range lines {
		l = strings.TrimRight(l, " \t")
		if len(l) >= indent {
			l = l[indent:]
		}
		lines[i] = l
	}
	return strings.Join(lines, "\n")
}

// writePage replaces the generated block of the page at path with body, or
// creates the page. It leaves the file alone when nothing changed.
func writePage(path, body string) error {
	before, after := "", ""
	old, err := os.ReadFile(path) //nolint:gosec // G304: path is a page in the docs directory.
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	default:
		var found bool
		before, after, found, err = split(string(old))
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if !found {
			return fmt.Errorf("%s has no %q marker; add the markers or move the file", path, beginPrefix)
		}
	}

	content := before + beginMarker + "\n" + body + endMarker + "\n" + after
	if string(old) == content {
		return nil
	}
	return os.WriteFile(path, []byte(content), 0o644) //nolint:gosec // G306: docs are meant to be readable by everyone.
}

// split returns the hand-written text before and after the generated block
// of a page, and whether the page has one.
func split(page string) (before, after string, found bool, err error) {
	start := strings.Index(page, beginPrefix)
	if start < 0 {
		return "", "", false, nil
	}
	end := strings.Index(page[start:], endMarker)
	if end < 0 {
		return "", "", true, fmt.Errorf("the generated block has no %q", endMarker)
	}
	after = page[start+end+len(endMarker):]
	return page[:start], strings.TrimPrefix(after, "\n"), true, nil
}

// removeStale deletes the generated pages in dir that pages doesn't list.
func removeStale(dir string, pages map[string]string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || filepath.Ext(name) != ".md" || pages[name] != "" {
			continue
		}
		path := filepath.Join(dir, name)
		old, err := os.ReadFile(path) //nolint:gosec // G304: path is a page in the docs directory.
		if err != nil {
			return err
		}
		before, after, found, err := split(string(old))
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if !found {
			continue // not a generated page
		}
		if strings.TrimSpace(before+after) != "" {
			return fmt.Errorf("%s documents a command that no longer exists and has hand-written text; move the text, then delete the file", path)
		}
		if err := os.Remove(path); err != nil { //nolint:gosec // G703: path is a page in the docs directory.
			return err
		}
	}
	return nil
}
