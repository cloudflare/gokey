package gokey

import (
	"testing"
)

func TestNewDRNGwithSeedShortInput(t *testing.T) {
	for _, seed := range [][]byte{
		{},
		{1, 2, 3},
		make([]byte, 11),
		make([]byte, 12),
		make([]byte, 27),
	} {
		if _, err := unwrapSeed("pass1", seed); err == nil {
			t.Fatalf("unwrapSeed accepted short seed of length %d", len(seed))
		}
		if _, err := NewDRNGwithSeed("pass1", "realm1", seed); err == nil {
			t.Fatalf("NewDRNGwithSeed accepted short seed of length %d", len(seed))
		}
	}
}
