package main

import "testing"

func TestPersonalPlacementMatches(t *testing.T) {
	const expected = "0::/byway-personal/0123456789abcdef0123456789abcdef\n"
	const legacy = "4:cpu,cpuacct:/session:legacy\n2:memory:/\n"
	for _, tt := range []struct {
		name   string
		record string
		want   bool
	}{
		{"unified", expected, true},
		{"hybrid", legacy + expected, true},
		{"hybrid reordered", expected + legacy, true},
		{"legacy only", legacy, false},
		{"wrong unified group", legacy + "0::/elsewhere\n", false},
		{"same group in a legacy hierarchy only", "4:cpu:" + expected[3:], false},
		{"duplicate unified record", expected + expected, false},
		{"conflicting unified record", expected + "0::/elsewhere\n", false},
		{"ambiguous unified controller", expected + "0:cpu:/elsewhere\n", false},
		{"partial record", expected[:len(expected)-1], false},
		{"malformed legacy row", expected + "garbage\n", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := personalPlacementMatches(tt.record, expected); got != tt.want {
				t.Fatalf("personalPlacementMatches() = %v, want %v", got, tt.want)
			}
		})
	}
}
