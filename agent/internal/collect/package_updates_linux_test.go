package collect

import "testing"

func TestPackageUpdateCounts(t *testing.T) {
	for _, test := range []struct {
		input string
		want  PackageUpdateCounts
		valid bool
	}{
		{"24;8\n", PackageUpdateCounts{24, 8}, true},
		{"0;0", PackageUpdateCounts{}, true},
		{"", PackageUpdateCounts{}, false},
		{"2;3", PackageUpdateCounts{}, false},
		{"2;-1", PackageUpdateCounts{}, false},
		{"warning\n2;1", PackageUpdateCounts{}, false},
		{"2;1;0", PackageUpdateCounts{}, false},
	} {
		got, err := parsePackageUpdates(test.input)
		if got != test.want || (err == nil) != test.valid {
			t.Errorf("%q: counts=%+v, error=%v", test.input, got, err)
		}
	}
}
