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

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// fakeTree builds a small command tree with a group, a read command with
// scopes, a write command, and a command that needs no API.
func fakeTree() *cobra.Command {
	root := &cobra.Command{Use: "falcon <command> <subcommand> [flags]"}
	root.PersistentFlags().StringP("profile", "p", "", "Use a specific profile")
	root.PersistentFlags().Bool("help", false, "Show help for command")
	root.AddGroup(&cobra.Group{ID: "platform", Title: "Platform Commands:"})

	widgets := &cobra.Command{Use: "widgets", Short: "Manage widgets by <id>", GroupID: "platform", Aliases: []string{"w"}}
	list := &cobra.Command{
		Use:         "list",
		Short:       "List widgets",
		Annotations: map[string]string{cmdutil.AnnotationScopes: "Widgets: Read"},
		Long: templates.LongDesc(`
			List widgets that match a filter.

			* first point
			* second point`) + "\n\nColumns:\n  id    The widget ID\n  name  The widget name",
		Example: templates.Examples(`
			# List widgets
			falcon widgets list --filter "name:'a|b'"`),
		RunE: func(*cobra.Command, []string) error { return nil },
	}
	list.Flags().String("filter", "", "FQL filter, such as `name:'x'`")
	list.Flags().Int("limit", 100, "Maximum number of widgets")
	del := &cobra.Command{
		Use:   "delete <id>...",
		Short: "Delete widgets by <id>",
		Annotations: map[string]string{
			cmdutil.AnnotationScopes: "Widgets: Read\n" +
				"Widgets: Write (with --force)",
		},
		RunE: func(*cobra.Command, []string) error { return nil },
	}
	cmdutil.AddWriteFlags(del, &cmdutil.WriteOptions{})
	widgets.AddCommand(list, del)

	version := &cobra.Command{
		Use:     "version",
		Short:   "Print the version",
		Example: "\n  \n",
		RunE:    func(*cobra.Command, []string) error { return nil },
	}
	root.AddCommand(widgets, version)
	return root
}

func generate(t *testing.T, dir string) {
	t.Helper()
	if err := Generate(fakeTree(), dir); err != nil {
		t.Fatalf("Generate: %v", err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test file in t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGeneratePages(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	generate(t, dir)

	page := read(t, filepath.Join(dir, "widgets.md"))
	for _, want := range []string{
		beginMarker + "\n# falcon widgets\n",
		"Aliases: `w`",
		"| [`falcon widgets list`](#falcon-widgets-list) | List widgets |",
		"## falcon widgets list\n\nList widgets that match a filter.\n\n- first point\n- second point\n\nColumns:\n\n```text\nid    The widget ID\nname  The widget name\n```",
		"**Required API scopes**\n\n- Widgets: Read\n",
		"- Widgets: Write (with --force)\n",
		"**Examples**\n\n```bash\n# List widgets\nfalcon widgets list --filter \"name:'a|b'\"\n```",
		"| `--filter` | string |  | FQL filter, such as name:'x' |",
		"| `--limit` | int | `100` | Maximum number of widgets |",
		"| `-y, --yes` | bool |  | Skip the confirmation prompt |",
		"## falcon widgets delete\n\nDelete widgets by &lt;id&gt;\n",
		"| [`falcon widgets delete`](#falcon-widgets-delete) | Delete widgets by &lt;id&gt; |",
		"```\nfalcon widgets delete <id>... [flags]\n```",
		endMarker + "\n",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("widgets.md has no %q:\n%s", want, page)
		}
	}
	if n := strings.Count(page, "This command changes tenant state"); n != 1 {
		t.Errorf("widgets.md has %d write notes, want 1 (delete only)", n)
	}

	index := read(t, filepath.Join(dir, "README.md"))
	for _, want := range []string{
		"## Platform Commands\n\n| Command | Description |\n|---------|-------------|\n| [`falcon widgets`](widgets.md) | Manage widgets by &lt;id&gt; |",
		"## Additional Commands\n\n| Command | Description |\n|---------|-------------|\n| [`falcon version`](version.md) | Print the version |",
		"| `-p, --profile` | string |  | Use a specific profile |",
	} {
		if !strings.Contains(index, want) {
			t.Errorf("README.md has no %q:\n%s", want, index)
		}
	}
	if strings.Contains(index, "`--help`") {
		t.Errorf("README.md lists --help in the global flags:\n%s", index)
	}
	for _, f := range []string{page, index} {
		if strings.Contains(f, "<id>") && !strings.Contains(f, "delete <id>...") {
			t.Errorf("a page has an unescaped <id> outside code:\n%s", f)
		}
	}
	version := read(t, filepath.Join(dir, "version.md"))
	if strings.Contains(version, "Required API scopes") {
		t.Error("version.md lists scopes")
	}
	if strings.Contains(version, "**Examples**") {
		t.Errorf("version.md has an Examples section for a blank Example:\n%s", version)
	}
}

func TestGenerateKeepsHandWrittenText(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	generate(t, dir)
	path := filepath.Join(dir, "widgets.md")

	const intro, notes = "Hand-written intro.\n\n", "\n## Notes\n\nHand-written notes.\n"
	stale := strings.Replace(read(t, path), "List widgets", "Stale text", 1)
	if err := os.WriteFile(path, []byte(intro+stale+notes), 0o600); err != nil {
		t.Fatal(err)
	}
	generate(t, dir)

	got := read(t, path)
	if !strings.HasPrefix(got, intro+beginMarker) {
		t.Errorf("intro was not kept:\n%s", got)
	}
	if !strings.HasSuffix(got, endMarker+"\n"+notes) {
		t.Errorf("notes were not kept:\n%s", got)
	}
	if strings.Contains(got, "Stale text") {
		t.Error("the generated block was not replaced")
	}

	// A second run changes nothing.
	before := got
	generate(t, dir)
	if after := read(t, path); after != before {
		t.Errorf("a second run changed the page:\n%s", after)
	}
}

func TestGenerateErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		file    string
		content string
		want    string
	}{
		{name: "page without markers", file: "widgets.md", content: "# Widgets\n", want: "has no"},
		{name: "unterminated block", file: "widgets.md", content: beginMarker + "\n# old\n", want: endMarker},
		{
			name:    "removed command with notes",
			file:    "gadgets.md",
			content: beginMarker + "\n# falcon gadgets\n" + endMarker + "\nNotes.\n",
			want:    "no longer exists",
		},
		{
			name:    "removed command with an unterminated block",
			file:    "gadgets.md",
			content: beginMarker + "\n# falcon gadgets\n",
			want:    endMarker,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tt.file), []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			err := Generate(fakeTree(), dir)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Generate() error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestGenerateRemovesStalePages(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stale := filepath.Join(dir, "gadgets.md")
	other := filepath.Join(dir, "notes.md")
	if err := os.WriteFile(stale, []byte(beginMarker+"\n# falcon gadgets\n"+endMarker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("# Not generated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	generate(t, dir)

	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("the page of a removed command was kept: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a page that isn't generated was removed: %v", err)
	}
}

func TestDedent(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"  # List\n  falcon x\n": "# List\nfalcon x",
		"    a\n      b  \n":     "a\n  b",
		"":                       "",
		"\n":                     "",
		"  \n  ":                 "",
		"\n  \t\n":               "",
	}
	for in, want := range tests {
		if got := dedent(in); got != want {
			t.Errorf("dedent(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFence(t *testing.T) {
	t.Parallel()
	tests := []struct{ body, want string }{
		{"ls", "```sh\nls\n```\n"},
		{"run -Raw=```x```", "````sh\nrun -Raw=```x```\n````\n"},
	}
	for _, tt := range tests {
		if got := fence("sh", tt.body); got != tt.want {
			t.Errorf("fence(%q) = %q, want %q", tt.body, got, tt.want)
		}
	}
}

// repoRoot is the repository root, relative to this package.
const repoRoot = "../.."

// docFiles are the markdown files checked into the repository that link to
// each other: the top-level guides and everything under docs/.
func docFiles(t *testing.T) []string {
	t.Helper()
	files := []string{"README.md", "CONTRIBUTING.md", "SUPPORT.md"}
	err := filepath.WalkDir(filepath.Join(repoRoot, "docs"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(path, ".md") {
			rel, err := filepath.Rel(repoRoot, path)
			if err != nil {
				return err
			}
			files = append(files, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

var (
	// linkRe matches a markdown link target: [text](target).
	linkRe = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	// headingRe matches an ATX heading.
	headingRe = regexp.MustCompile(`(?m)^#{1,6} (.+)$`)
)

// stripFences removes fenced code blocks, whose content is not markdown. A
// block ends at a fence at least as long as the one that opened it.
func stripFences(content string) string {
	var out []string
	open := ""
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		ticks := trimmed[:len(trimmed)-len(strings.TrimLeft(trimmed, "`"))]
		switch {
		case open == "" && len(ticks) >= 3:
			open = ticks
		case open != "" && len(ticks) >= len(open) && trimmed == ticks:
			open = ""
		case open == "":
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// slug is the anchor GitHub gives a heading.
func slug(heading string) string {
	s := strings.ToLower(strings.TrimSpace(heading))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-' || r == '_' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		}
	}
	return b.String()
}

func anchors(content string) map[string]bool {
	out := map[string]bool{}
	for _, m := range headingRe.FindAllStringSubmatch(stripFences(content), -1) {
		out[slug(m[1])] = true
	}
	return out
}

// TestDocLinks checks that every relative link in the docs points at a file
// that exists, and that every #fragment matches a heading.
func TestDocLinks(t *testing.T) {
	t.Parallel()
	pages := map[string]string{}
	for _, f := range docFiles(t) {
		b, err := os.ReadFile(filepath.Join(repoRoot, f)) //nolint:gosec // G304: files in this repository.
		if err != nil {
			t.Fatal(err)
		}
		pages[filepath.ToSlash(f)] = string(b)
	}

	for file, content := range pages {
		body := stripFences(content)
		for _, m := range linkRe.FindAllStringSubmatch(body, -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			path, frag, _ := strings.Cut(target, "#")
			dest := file
			if path != "" {
				dest = filepath.ToSlash(filepath.Clean(filepath.Join(filepath.Dir(file), path)))
				if _, err := os.Stat(filepath.Join(repoRoot, dest)); err != nil {
					t.Errorf("%s links to %s, which does not exist", file, target)
					continue
				}
			}
			if frag == "" {
				continue
			}
			destContent, ok := pages[dest]
			if !ok {
				continue // a link into a file this test doesn't read
			}
			if !anchors(destContent)[frag] {
				t.Errorf("%s links to %s, but %s has no heading #%s", file, target, dest, frag)
			}
		}
	}
}

func TestSlug(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"falcon hosts list":                "falcon-hosts-list",
		"Saving with `auth config`":        "saving-with-auth-config",
		"Client secret in the OS keychain": "client-secret-in-the-os-keychain",
		"1. Install the CLI":               "1-install-the-cli",
	}
	for in, want := range tests {
		if got := slug(in); got != want {
			t.Errorf("slug(%q) = %q, want %q", in, got, want)
		}
	}
}
