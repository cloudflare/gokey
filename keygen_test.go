package gokey

import (
	"crypto/rand"
	"testing"
	"time"
	"unicode"
)

func TestGenPass(t *testing.T) {
	spec := &PasswordSpec{16, 2, 2, 1, 1, ""}
	keygen := &KeyGen{rand.Reader}

	_, err := keygen.GeneratePassword(spec)
	if err != nil {
		t.Fatal(err)
	}
}

func TestAllowedChars(t *testing.T) {
	for _, c := range chars {
		if !unicode.IsLower(c) && !unicode.IsUpper(c) && !unicode.IsSymbol(c) && !unicode.IsPunct(c) && !unicode.IsDigit(c) {
			t.Fatalf("not used character %c in allowed character string", c)
		}
	}
}

func TestUnsatisfiableSpec(t *testing.T) {
	for _, spec := range []*PasswordSpec{
		{Length: 16},
		{Length: 16, Upper: 1, Special: 1, AllowedSpecial: "€"},
	} {
		done := make(chan error, 1)
		go func() {
			keygen := &KeyGen{rand.Reader}
			_, err := keygen.GeneratePassword(spec)
			done <- err
		}()

		select {
		case err := <-done:
			if err == nil {
				t.Errorf("expected an error for %+v", *spec)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("GeneratePassword did not return for %+v", *spec)
		}
	}
}
