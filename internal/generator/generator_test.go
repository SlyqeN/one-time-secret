package generator

import (
	"strings"
	"testing"
)

func TestNewSlug_Length(t *testing.T) {
	length := 6
	slug, err := NewSlug(length)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(slug) != length {
		t.Errorf("expected length %d, got %d", length, len(slug))
	}
}

func TestNewSlug_OnlyAllowedCharacters(t *testing.T) {
	slug, err := NewSlug(50)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, ch := range slug {
		if !strings.ContainsRune(charset, ch) {
			t.Errorf("character %c not allowed in charset", ch)
		}
	}
}

func TestNewSlug_NotAlwaysSame(t *testing.T) {
	slug1, err := NewSlug(10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	slug2, err := NewSlug(10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if slug1 == slug2 {
		t.Errorf("expected generated slugs to differ: %s == %s", slug1, slug2)
	}
}
