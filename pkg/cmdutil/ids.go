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
	"bufio"
	"fmt"
	"io"
	"slices"
	"strings"
)

// maxIDLine is the longest line ReadIDs accepts on stdin.
const maxIDLine = 1024 * 1024

// ReadIDs returns the IDs a command acts on: its arguments, or the lines of
// in when the only argument is "-". White space around each ID is trimmed,
// blank lines and duplicates are dropped, and the order is kept. "-" with
// other arguments, or no IDs at all, is a FlagError. what names the IDs in
// the errors, such as "alert IDs" or "CIDs".
//
// IDs from stdin mean the terminal can't answer a prompt, so a write command
// that reads them needs --yes; WriteOptions.CheckCanConfirm says so.
func ReadIDs(args []string, in io.Reader, what string) ([]string, error) {
	raw := args
	if len(args) == 1 && args[0] == "-" {
		raw = nil
		sc := bufio.NewScanner(in)
		sc.Buffer(make([]byte, 0, 64*1024), maxIDLine)
		for sc.Scan() {
			raw = append(raw, sc.Text())
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("read %s from stdin: %w", what, err)
		}
		if ids := uniqueIDs(raw); len(ids) > 0 {
			return ids, nil
		}
		return nil, FlagErrorf("no %s on stdin", what)
	}
	if slices.Contains(args, "-") {
		return nil, FlagErrorf(`"-" reads %s from stdin and can't be combined with arguments`, what)
	}
	if ids := uniqueIDs(raw); len(ids) > 0 {
		return ids, nil
	}
	return nil, FlagErrorf("no %s given", what)
}

// uniqueIDs trims each value and returns the non-blank ones, once each, in
// order.
func uniqueIDs(raw []string) []string {
	seen := make(map[string]bool, len(raw))
	ids := make([]string, 0, len(raw))
	for _, r := range raw {
		id := strings.TrimSpace(r)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids
}
