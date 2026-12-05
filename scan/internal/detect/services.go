package detect

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// findServices reads systemd units and init scripts in an unpacked tree and returns,
// for each program they start, the unit or script that starts it. The report uses it
// to say which vulnerable library is loaded by a program that runs as a service.
// Absolute program paths are returned as written in the definition.
func findServices(root string, locate func(string) string) map[string]string {
	out := map[string]string{}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		slash := filepath.ToSlash(p)
		isUnit := strings.HasSuffix(slash, ".service") && strings.Contains(slash, "/systemd/")
		isInit := strings.Contains(slash, "/etc/init.d/") || strings.Contains(slash, "/etc/rc.d/init.d/")
		if !isUnit && !isInit {
			return nil
		}
		if st, err := d.Info(); err != nil || st.Size() > 256<<10 {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			var m []string
			if isUnit {
				m = unitExec.FindStringSubmatch(line)
			} else {
				m = initExec.FindStringSubmatch(line)
			}
			if m != nil {
				if _, ok := out[m[1]]; !ok {
					out[m[1]] = locate(p)
				}
			}
		}
		return nil
	})
	return out
}

var (
	unitExec = regexp.MustCompile(`^Exec(?:Start|StartPre)=[-@:+!]*(/[\w./+-]+)`)
	// procd (OpenWrt), start-stop-daemon, and the PROG=/DAEMON= conventions
	initExec = regexp.MustCompile(`(?:procd_set_param\s+command|--exec|^(?:PROG|DAEMON|BIN|prog)=)\s*["']?(/[\w./+-]+)`)
)
