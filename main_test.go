package main

import (
	"os"
	"testing"
)

func TestParseMode(t *testing.T) {
	cases := []struct {
		in   string
		want os.FileMode
	}{
		{"0660", 0o660},
		{"0750", 0o750},
		{"02750", 0o750 | os.ModeSetgid},
		{"0o2750", 0o750 | os.ModeSetgid},
		{"01777", 0o777 | os.ModeSticky},
		{"04755", 0o755 | os.ModeSetuid},
	}
	for _, c := range cases {
		got, err := parseMode(c.in)
		if err != nil {
			t.Errorf("parseMode(%q) error: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("parseMode(%q) = %v, want %v", c.in, got, c.want)
		}
	}
	if _, err := parseMode("xyz"); err == nil {
		t.Error("expected error for non-octal input")
	}
}
