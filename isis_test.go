package isis_test

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/mdlayher/isis"
)

// diff compares two values of the same static type, returning a non-empty,
// human readable description of the difference when the values are not
// equal. Comparisons compare AreaAddress and netip.Addr by value, which cmp
// otherwise refuses for their unexported fields, a *Circuit by identity,
// since it is a handle whose fields are all unexported, and an error by
// its text, which is what a test pins.
func diff[T any](tb testing.TB, want, got T) string {
	tb.Helper()

	return cmp.Diff(
		want, got,
		cmp.Comparer(func(x, y isis.AreaAddress) bool { return x == y }),
		cmp.Comparer(func(x, y netip.Addr) bool { return x == y }),
		cmp.Comparer(func(x, y *isis.Circuit) bool { return x == y }),
		cmp.Comparer(func(x, y error) bool {
			if x == nil || y == nil {
				return x == y
			}

			return x.Error() == y.Error()
		}),
	)
}

// stringsOf renders each of vs with String, for comparison.
func stringsOf[T fmt.Stringer](vs []T) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.String())
	}

	return out
}

// hexFixture returns the capture stored as hexadecimal in the named file,
// a fresh copy for the caller to mutate.
func hexFixture(tb testing.TB, name string) []byte {
	tb.Helper()

	s, err := os.ReadFile(name)
	if err != nil {
		tb.Fatalf("failed to read capture: %v", err)
	}

	b, err := hex.DecodeString(strings.TrimSpace(string(s)))
	if err != nil {
		tb.Fatalf("failed to decode capture: %v", err)
	}

	return b
}
