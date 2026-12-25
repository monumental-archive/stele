package derive_test

import (
	"testing"

	"github.com/monumental-archive/stele/internal/derive"
	"github.com/monumental-archive/stele/internal/jsonx"
)

// What a record lost is counted by line, and nothing else about the file
// is read. Asserted as the JSON a caller decodes, so the names it reads
// the counts by are held too.
func TestCompareRecord(t *testing.T) {
	for _, tc := range []struct {
		name      string
		base, now string
		want      string
	}{
		{
			name: "nothing changed", base: "one\ntwo\n", now: "one\ntwo\n",
			want: `{"path":"a.txt","recorded":2,"lost":0}`,
		},
		{
			name: "a changed line", base: "one\ntwo\n", now: "one\n2\n",
			want: `{"path":"a.txt","recorded":2,"lost":1}`,
		},
		{name: "a file that is gone", base: "one\ntwo\n", want: `{"path":"a.txt","recorded":2,"lost":2}`},
		{
			name: "lines re-sorted, and one added", base: "one\ntwo\n", now: "two\nthree\none\n",
			want: `{"path":"a.txt","recorded":2,"lost":0}`,
		},
		{
			name: "a line said twice is one promise", base: "one\n",
			want: `{"path":"a.txt","recorded":1,"lost":1}`,
		},
		{
			name: "an empty line is none", base: "one\n\n\n", now: "one",
			want: `{"path":"a.txt","recorded":1,"lost":0}`,
		},
		{
			name: "a line end is not the line", base: "one\r\ntwo\r\n", now: "one\ntwo\n",
			want: `{"path":"a.txt","recorded":2,"lost":0}`,
		},
		{
			name: "a tab does not end a line", base: "f\tone\n", now: "f\ttwo\n",
			want: `{"path":"a.txt","recorded":1,"lost":1}`,
		},
		{name: "a base that recorded nothing", now: "one\n", want: `{"path":"a.txt","recorded":0,"lost":0}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := jsonx.Marshal(derive.CompareRecord("a.txt", []byte(tc.base), []byte(tc.now)))
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}

			if string(got) != tc.want {
				t.Errorf("CompareRecord() = %s, want %s", got, tc.want)
			}
		})
	}
}
