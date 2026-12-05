package detect

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/benheise/Xenolith/scan/internal/unpack"
)

// A stand-in for blint: writes a fixed CycloneDX document to the -o path.
const fakeBlint = `#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then out="$2"; shift; fi
  shift
done
cat > "$out" <<'JSON'
{"bomFormat":"CycloneDX","specVersion":"1.6",
 "metadata":{"tools":{"components":[{"name":"blint","version":"4.1.1"}]}},
 "components":[
  {"group":"androidx.activity","name":"activity","version":"1.13.0","purl":"pkg:maven/androidx.activity/activity@1.13.0?type=jar",
   "properties":[{"name":"internal:srcFile","value":"androidx.activity_activity.version"}],
   "evidence":{"identity":{"field":"purl","confidence":1.0}}},
  {"group":"androidx.arch.core","name":"core-runtime","version":"dynamic","purl":"pkg:maven/androidx.arch.core/core-runtime@dynamic",
   "evidence":{"identity":{"field":"purl","confidence":0.2}}},
  {"name":"libc.so.6","purl":"pkg:file/libc.so.6","evidence":{"identity":{"field":"purl","confidence":0.5}}},
  {"name":"cel.dev/expr","version":"v0.25.2","purl":"pkg:golang/cel.dev/expr@v0.25.2",
   "evidence":{"identity":[{"field":"purl","confidence":1.0}]}},
  {"name":"guessed","version":"1.0","purl":"pkg:generic/guessed@1.0","evidence":{"identity":{"field":"purl","confidence":0.3}}}
 ]}
JSON
`

func TestBlintLayer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in blint is a shell script")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "blint")
	if err := os.WriteFile(bin, []byte(fakeBlint), 0o755); err != nil {
		t.Fatal(err)
	}
	tree := t.TempDir()
	os.MkdirAll(filepath.Join(tree, "META-INF"), 0o755)
	os.WriteFile(filepath.Join(tree, "META-INF", "androidx.activity_activity.version"), []byte("1.13.0\n"), 0o644)
	res := &unpack.Result{Trees: []string{tree},
		Entries: []unpack.Entry{{Path: filepath.Join(tree, "META-INF", "androidx.activity_activity.version"), Location: "app.apk!/META-INF/androidx.activity_activity.version"}}}
	comps, eng, err := runBlint(context.Background(), res, bin, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if eng.Version != "4.1.1" {
		t.Errorf("engine %+v", eng)
	}
	got := map[string]Component{}
	for _, c := range comps {
		got[c.Name] = c
	}
	if len(got) != 2 {
		t.Fatalf("components %v (want activity and cel.dev/expr only: no file, dynamic or low-confidence entries)", comps)
	}
	a := got["activity"]
	if a.Group != "androidx.activity" || a.Version != "1.13.0" || a.Confidence != 0.8 || a.PURL != "pkg:maven/androidx.activity/activity@1.13.0" ||
		len(a.Locations) != 1 || a.Locations[0] != "app.apk!/META-INF/androidx.activity_activity.version" {
		t.Errorf("activity: %+v", a)
	}
	if g := got["cel.dev/expr"]; g.Version != "v0.25.2" || g.Confidence != 0.8 {
		t.Errorf("go module: %+v", g)
	}
}
