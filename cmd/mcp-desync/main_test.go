package main

import (
	"bytes"
	"net"
	"reflect"
	"strconv"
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

func TestPlainSuppressesCommandBannerEntirely(t *testing.T) {
	oldProfile := lipgloss.Writer.Profile
	t.Cleanup(func() { lipgloss.Writer.Profile = oldProfile })
	lipgloss.Writer.Profile = colorprofile.TrueColor

	if _, err := parseGlobalFlags([]string{"--plain", "run"}); err != nil {
		t.Fatal(err)
	}

	var output bytes.Buffer
	writeCommandBanner(&output, "run", lipgloss.Writer.Profile, false, true)
	if output.Len() != 0 {
		t.Fatalf("plain-mode command output contains banner: %q", output.String())
	}
}

func TestCommandBannerSuppressedByNoColorOrNonTTY(t *testing.T) {
	for _, test := range []struct {
		name    string
		noColor bool
		isTTY   bool
	}{
		{name: "NO_COLOR", noColor: true, isTTY: true},
		{name: "non-TTY", isTTY: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			writeCommandBanner(&output, "run", colorprofile.TrueColor, test.noColor, test.isTTY)
			if output.Len() != 0 {
				t.Fatalf("banner should be omitted, got %q", output.String())
			}
		})
	}
}

func TestResolvePortsFallsBackWhenDefaultIsOccupied(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	occupiedPort := listener.Addr().(*net.TCPAddr).Port

	selections, err := resolvePorts([]portRequest{{
		name:        "test target",
		defaultPort: occupiedPort,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(selections) != 1 {
		t.Fatalf("got %d selections, want 1", len(selections))
	}
	selected := selections[0]
	if selected.port == occupiedPort {
		t.Fatalf("selected occupied default port %d", occupiedPort)
	}
	if !selected.fallback {
		t.Fatal("selection did not report that it fell back")
	}
	check, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(selected.port)))
	if err != nil {
		t.Fatalf("selected port %d is not available: %v", selected.port, err)
	}
	check.Close()
}

func TestResolvePortsDoesNotChangeExplicitPort(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	explicitPort := listener.Addr().(*net.TCPAddr).Port

	selections, err := resolvePorts([]portRequest{{
		name:        "test target",
		defaultPort: defaultGoPort,
		requested:   strconv.Itoa(explicitPort),
		explicit:    true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if selections[0].port != explicitPort {
		t.Fatalf("selected port %d, want explicit port %d", selections[0].port, explicitPort)
	}
	if selections[0].fallback {
		t.Fatal("explicit port must not be marked as a fallback")
	}
}
