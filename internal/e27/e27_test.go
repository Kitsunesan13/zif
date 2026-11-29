package e27

import "testing"

// TestSelfTest runs the built-in cipher and vault sanity checks
// (the same checks as `zif -t`).
func TestSelfTest(t *testing.T) {
	if err := SelfTest(); err != nil {
		t.Fatal(err)
	}
}
