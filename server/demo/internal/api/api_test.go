package api

import "testing"

func TestAddr(t *testing.T) {
	cases := []struct {
		addr, port, want string
	}{
		{":8090", "10000", ":8090"},
		{"", "10000", ":10000"},
		{"", "", ":8090"},
		{"127.0.0.1:9000", "", "127.0.0.1:9000"},
	}
	for _, tc := range cases {
		if got := Addr(tc.addr, tc.port); got != tc.want {
			t.Fatalf("Addr(%q,%q) = %q, want %q", tc.addr, tc.port, got, tc.want)
		}
	}
}
