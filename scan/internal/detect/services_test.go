package detect

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFindServices(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("lib/systemd/system/ssh.service", "[Service]\nExecStartPre=/usr/sbin/sshd -t\nExecStart=-/usr/sbin/sshd -D $SSHD_OPTS\n")
	write("etc/init.d/dropbear", "#!/bin/sh /etc/rc.common\nstart_service() {\n\tprocd_open_instance\n\tprocd_set_param command /usr/sbin/dropbear -F -P /var/run/dropbear.pid\n}\n")
	write("etc/init.d/lighttpd", "#!/bin/sh\nDAEMON=/usr/sbin/lighttpd\nstart-stop-daemon --start --exec /usr/sbin/lighttpd\n")
	write("usr/share/doc/x.service", "ExecStart=/bin/false\n") // not under a systemd directory
	got := findServices(root, func(p string) string { r, _ := filepath.Rel(root, p); return "fw!" + filepath.ToSlash(r) })
	want := map[string]string{
		"/usr/sbin/sshd":     "fw!lib/systemd/system/ssh.service",
		"/usr/sbin/dropbear": "fw!etc/init.d/dropbear",
		"/usr/sbin/lighttpd": "fw!etc/init.d/lighttpd",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
}

func TestSameLibrary(t *testing.T) {
	for _, tc := range []struct {
		file, comp string
		want       bool
	}{
		{"libilbc-2", "libilbc", true},
		{"libopencore-amrnb-0", "opencore-amr", true},
		{"libbcg729", "bcg729", true},
		{"libsbc-1", "sbc", true},
		{"libwireshark", "zlib", false},
		{"libz", "zlib", false},
	} {
		if got := sameLibrary(tc.file, tc.comp); got != tc.want {
			t.Errorf("sameLibrary(%q, %q) = %v", tc.file, tc.comp, got)
		}
	}
}
