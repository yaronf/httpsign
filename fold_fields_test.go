package httpsign

import (
	"net/http"
	"testing"
)

func TestFoldFieldsTrimsOnlySPAndHTAB(t *testing.T) {
	t.Parallel()
	nbsp := "\u00a0"
	cases := []struct {
		name string
		in   []string
		want string
	}{
		{name: "sp", in: []string{"  v  "}, want: "v"},
		{name: "htab", in: []string{"\tv\t"}, want: "v"},
		{name: "mixed ows", in: []string{" \t v \t "}, want: "v"},
		{name: "inner spaces kept", in: []string{"a  b"}, want: "a  b"},
		{name: "nbsp not trimmed", in: []string{nbsp + "v" + nbsp}, want: nbsp + "v" + nbsp},
		{name: "join multiple", in: []string{" a ", " b "}, want: "a, b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := foldFields(tc.in); got != tc.want {
				t.Fatalf("foldFields(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestBinarySequenceTrimsSPAndHTAB(t *testing.T) {
	t.Parallel()
	req, err := http.NewRequest("GET", "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("x-a", " v ")
	req.Header.Add("x-a", "\tw\t")
	message, err := parseRequest(req, false, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := message.getHeader("x-a", false, true, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := encodeBytes([]byte("v")) + ", " + encodeBytes([]byte("w"))
	if len(got) != 1 || got[0] != want {
		t.Fatalf("getHeader(bs) = %#v, want [%q]", got, want)
	}
}
