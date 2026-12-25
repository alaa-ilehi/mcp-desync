package main

import (
	"reflect"
	"testing"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
)

func TestParseGlobalPlainFlag(t *testing.T) {
	oldProfile := lipgloss.Writer.Profile
	t.Cleanup(func() { lipgloss.Writer.Profile = oldProfile })
	lipgloss.Writer.Profile = colorprofile.TrueColor

	args, err := parseGlobalFlags([]string{"--plain", "run", "--repo-root", "repo"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"run", "--repo-root", "repo"}; !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %v, want %v", args, want)
	}
	if lipgloss.Writer.Profile != colorprofile.NoTTY {
		t.Fatalf("profile = %s, want NoTTY", lipgloss.Writer.Profile)
	}
}

func TestParseGlobalPlainFlagAfterCommand(t *testing.T) {
	oldProfile := lipgloss.Writer.Profile
	t.Cleanup(func() { lipgloss.Writer.Profile = oldProfile })
	lipgloss.Writer.Profile = colorprofile.TrueColor

	args, err := parseGlobalFlags([]string{"enginea", "--plain=false", "--go", "http://localhost"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"enginea", "--go", "http://localhost"}; !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %v, want %v", args, want)
	}
	if lipgloss.Writer.Profile != colorprofile.TrueColor {
		t.Fatalf("profile = %s, want TrueColor", lipgloss.Writer.Profile)
	}
}

func TestParseGlobalPlainFlagHonorsOptionTerminator(t *testing.T) {
	oldProfile := lipgloss.Writer.Profile
	t.Cleanup(func() { lipgloss.Writer.Profile = oldProfile })
	lipgloss.Writer.Profile = colorprofile.TrueColor

	args, err := parseGlobalFlags([]string{"run", "--", "--plain"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"run", "--", "--plain"}; !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %v, want %v", args, want)
	}
	if lipgloss.Writer.Profile != colorprofile.TrueColor {
		t.Fatalf("profile = %s, want TrueColor", lipgloss.Writer.Profile)
	}
}
