package unpack

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func odcEntry(name string, mode int, data string) string {
	return fmt.Sprintf("070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o%s\x00%s",
		0, 1, mode, 0, 0, 1, 0, 0, len(name)+1, len(data), name, data)
}

func TestCpioOdc(t *testing.T) {
	// macOS installer payloads: odc cpio inside gzip.
	arc := odcEntry(".", 0o40755, "") +
		odcEntry("./Applications/App.app/Contents/Info.plist", 0o100644, "<plist/>") +
		odcEntry("./Applications/App.app/Contents/MacOS/App", 0o100755, strings.Repeat("x", 300)) +
		odcEntry("./link", 0o120755, "App") +
		odcEntry("TRAILER!!!", 0, "")
	dir := t.TempDir()
	p := filepath.Join(dir, "Payload")
	os.WriteFile(p, gz(t, []byte(arc)), 0o644)
	r, err := Run(p, Options{Root: filepath.Join(dir, "out")})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Cleanup()
	got := map[string]bool{}
	for _, e := range r.Entries {
		got[e.Location] = true
	}
	for _, want := range []string{"Payload!/Payload.decompressed!/Applications/App.app/Contents/Info.plist", "Payload!/Payload.decompressed!/Applications/App.app/Contents/MacOS/App"} {
		if !got[want] {
			t.Errorf("missing %s; got %v; not inspected %v", want, got, r.NotInspected)
		}
	}
	if len(r.NotInspected) != 0 {
		t.Errorf("not inspected: %v", r.NotInspected)
	}
}
