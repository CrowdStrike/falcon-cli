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

package output

import (
	"slices"
	"testing"
)

type filterItem struct {
	Name     string
	Provider string
	Count    string
}

var filterItemDef = &TableDefinition{
	Headers: []string{"NAME", "PROVIDER", "COUNT"},
	RowFunc: func(item any) []string {
		r, ok := item.(*filterItem)
		if !ok {
			return nil
		}
		return []string{r.Name, r.Provider, r.Count}
	},
}

func TestFilterAndSort(t *testing.T) {
	t.Parallel()

	items := []*filterItem{
		{Name: "bucket", Provider: "aws", Count: "10"},
		{Name: "vault", Provider: "Azure", Count: "9"},
		{Name: "cluster", Provider: "gcp", Count: "100"},
		{Name: "queue", Provider: "aws", Count: "2"},
	}

	tests := []struct {
		name string
		opts *FilterOptions
		want []string
	}{
		{name: "nil options keep input", opts: nil, want: []string{"bucket", "vault", "cluster", "queue"}},
		{name: "empty options keep input", opts: &FilterOptions{}, want: []string{"bucket", "vault", "cluster", "queue"}},
		{name: "grep matches any column", opts: &FilterOptions{Grep: "aws"}, want: []string{"bucket", "queue"}},
		{name: "grep ignores case", opts: &FilterOptions{Grep: "AZURE"}, want: []string{"vault"}},
		{name: "grep with no match", opts: &FilterOptions{Grep: "oracle"}, want: []string{}},
		{name: "sort by string column", opts: &FilterOptions{SortBy: "name"}, want: []string{"bucket", "cluster", "queue", "vault"}},
		{name: "sort descending", opts: &FilterOptions{SortBy: "-name"}, want: []string{"vault", "queue", "cluster", "bucket"}},
		{name: "sort column name ignores case", opts: &FilterOptions{SortBy: "NaMe"}, want: []string{"bucket", "cluster", "queue", "vault"}},
		{name: "numeric columns sort as numbers", opts: &FilterOptions{SortBy: "count"}, want: []string{"queue", "vault", "bucket", "cluster"}},
		{name: "sort is stable for equal keys", opts: &FilterOptions{SortBy: "provider"}, want: []string{"vault", "bucket", "queue", "cluster"}},
		{name: "unknown sort column keeps order", opts: &FilterOptions{SortBy: "region"}, want: []string{"bucket", "vault", "cluster", "queue"}},
		{name: "grep then sort", opts: &FilterOptions{Grep: "aws", SortBy: "-count"}, want: []string{"bucket", "queue"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := slices.Clone(items)

			got := FilterAndSort(in, filterItemDef, tt.opts)

			names := make([]string, 0, len(got))
			for _, it := range got {
				names = append(names, it.Name)
			}
			if !slices.Equal(names, tt.want) {
				t.Errorf("FilterAndSort() = %q, want %q", names, tt.want)
			}
			if !slices.Equal(in, items) {
				t.Errorf("FilterAndSort() reordered its input")
			}
		})
	}
}

func TestFilterAndSort_NilDefinition(t *testing.T) {
	t.Parallel()
	items := []*filterItem{{Name: "b"}, {Name: "a"}}
	got := FilterAndSort(items, nil, &FilterOptions{Grep: "zzz", SortBy: "name"})
	if !slices.Equal(got, items) {
		t.Errorf("FilterAndSort() with nil definition changed the items")
	}
}

func TestFilterAndSortMixedColumn(t *testing.T) {
	t.Parallel()

	for _, names := range [][]string{
		{"2", "10", "1a"},
		{"10", "1a", "2"},
		{"1a", "2", "10"},
	} {
		items := make([]*filterItem, 0, len(names))
		for _, name := range names {
			items = append(items, &filterItem{Name: name})
		}
		for _, tc := range []struct {
			column string
			want   []string
		}{
			{column: "name", want: []string{"10", "1a", "2"}},
			{column: "-name", want: []string{"2", "1a", "10"}},
		} {
			sorted := FilterAndSort(items, filterItemDef, &FilterOptions{SortBy: tc.column})
			got := make([]string, 0, len(sorted))
			for _, item := range sorted {
				got = append(got, item.Name)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("sorting %v by %q = %v, want %v", names, tc.column, got, tc.want)
			}
		}
	}
}
