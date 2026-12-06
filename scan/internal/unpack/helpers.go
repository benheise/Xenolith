package unpack

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Helpers are optional external unpackers. The binary works without them and
// lists what it skipped because one was missing.
var helperNames = map[string][]string{
	"7z":          {"7zz", "7z", "7za"},
	"innoextract": {"innoextract"},
	"unblob":      {"unblob"},
	"bwrap":       {"bwrap"}, // not an unpacker: the sandbox the others run in
}

func findHelpers(mode string) map[string]string {
	found := map[string]string{}
	for name, candidates := range helperNames {
		found[name] = ""
		if mode == "none" {
			continue
		}
		for _, c := range candidates {
			if p, err := exec.LookPath(c); err == nil {
				found[name] = p
				break
			}
		}
	}
	if bw := found["bwrap"]; bw != "" && !sandboxWorks(bw) {
		// installed, but this host does not allow it new namespaces (a container
		// without privileges, a kernel that restricts unprivileged user namespaces)
		found["bwrap"] = ""
		SandboxUnusable = bw
	}
	return found
}

// SandboxUnusable is the bubblewrap that was found but could not run here.
var SandboxUnusable string

var sandboxChecked = map[string]bool{}

func sandboxWorks(bw string) bool {
	if ok, done := sandboxChecked[bw]; done {
		return ok
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := exec.CommandContext(ctx, bw, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
		"--unshare-all", "--die-with-parent", "--new-session", "true").Run()
	sandboxChecked[bw] = err == nil
	return err == nil
}

const helperTimeout = 20 * time.Minute

// extractWithHelper runs an external unpacker into dir, then registers what it
// produced. Helpers run with a timeout, an empty environment apart from PATH, and
// the extraction directory as their working directory.
func (r *Result) extractWithHelper(helper, kind, p, dir, location string, depth int) (int, error) {
	bin := r.Helpers[helper]
	if bin == "" {
		return 0, errHelperMissing
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return 0, err
	}
	var args []string
	switch helper {
	case "7z":
		args = []string{"x", "-y", "-p", "-bd", "-bso0", "-bsp0", "-o" + dir, abs}
	case "innoextract":
		args = []string{"--silent", "--extract", "--output-dir", dir, abs}
	case "unblob":
		args = []string{"--extract-dir", dir, "--depth", fmt.Sprint(r.opts.MaxDepth), abs}
	default:
		return 0, fmt.Errorf("unknown helper %s", helper)
	}
	ctx, cancel := context.WithTimeout(context.Background(), helperTimeout)
	defer cancel()
	cmd := r.helperCommand(ctx, dir, []string{abs}, bin, args...)
	out, runErr := cmd.CombinedOutput()
	if kind == "msi" && runErr == nil {
		r.renameMSI(bin, dir, location)
	}
	n, regErr := r.registerTree(dir, location, depth)
	if n == 0 {
		msg := string(out)
		if len(msg) > 300 {
			msg = msg[:300]
		}
		if runErr != nil {
			if isEncryptedMessage(msg) {
				return 0, errEncrypted
			}
			return 0, fmt.Errorf("%s failed: %v %s", helper, runErr, trim(msg))
		}
		return 0, fmt.Errorf("%s produced no files", helper)
	}
	if runErr != nil && !errors.Is(regErr, errLimit) {
		return n, fmt.Errorf("%s exited with %v", helper, runErr)
	}
	return n, regErr
}

// registerTree records files a helper wrote and recurses into them, enforcing the
// byte and file limits after the fact (over-limit files are removed).
func (r *Result) registerTree(dir, location string, depth int) (int, error) {
	n := 0
	var limitErr error
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || limitErr != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			_ = os.Remove(p) // never keep links a helper created
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		st, err := d.Info()
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		if r.files >= r.opts.MaxFiles || r.written+st.Size() > r.opts.MaxBytes {
			_ = os.Remove(p)
			limitErr = fmt.Errorf("%w: helper output exceeded the extraction limits", errLimit)
			return nil
		}
		r.files++
		r.written += st.Size()
		loc := location + "!/" + filepath.ToSlash(rel)
		r.Entries = append(r.Entries, Entry{Path: p, Location: loc, Size: st.Size(), Depth: depth})
		n++
		r.consider(p, loc, st.Size(), depth)
		return nil
	})
	return n, limitErr
}

func isEncryptedMessage(msg string) bool {
	for _, w := range []string{"Wrong password", "encrypted", "Can not open encrypted", "password"} {
		if containsFold(msg, w) {
			return true
		}
	}
	return false
}

func containsFold(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexFold(s, sub) >= 0
}

func indexFold(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		match := true
		for j := 0; j < len(sub); j++ {
			a, b := s[i+j], sub[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func trim(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' || s[i] == '\r' {
			out = append(out, ' ')
		} else {
			out = append(out, s[i])
		}
	}
	return string(out)
}

// renameMSI replaces what 7-Zip gives for an MSI (table streams and cabinets whose
// members are named by File-table keys) with the installed tree: each cabinet is
// unpacked and its members moved to the paths the Directory/Component/File tables
// give them. Without readable tables the cabinets are left for the normal recursion.
func (r *Result) renameMSI(bin, dir, location string) {
	names, ok, err := msiNames(dir)
	if err != nil {
		r.skip(location, "MSI tables unreadable, files keep their cabinet names: "+err.Error())
	}
	if !ok || len(names) == 0 {
		return
	}
	cabs, _ := filepath.Glob(filepath.Join(dir, "*.cab"))
	for _, cab := range cabs {
		tmp, err := os.MkdirTemp(dir, ".cab-")
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), helperTimeout)
		cmd := r.helperCommand(ctx, tmp, []string{cab}, bin, "x", "-y", "-p", "-bd", "-bso0", "-bsp0", "-o"+tmp, cab)
		runErr := cmd.Run()
		cancel()
		if runErr != nil {
			_ = os.RemoveAll(tmp)
			continue // leave the cabinet for the normal recursion
		}
		_ = filepath.WalkDir(tmp, func(p string, d os.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			rel, _ := filepath.Rel(tmp, p)
			key := filepath.ToSlash(rel)
			target, ok := names[key]
			if !ok {
				target = filepath.Base(cab) + "/" + key
			}
			clean, safe := safeName(target)
			if !safe {
				clean = filepath.Base(cab) + "/" + key
			}
			dst := filepath.Join(dir, filepath.FromSlash(clean))
			for i := 2; ; i++ { // two files may install to the same name (per-architecture copies)
				if _, err := os.Lstat(dst); errors.Is(err, os.ErrNotExist) {
					break
				}
				dst = filepath.Join(dir, filepath.FromSlash(clean)) + fmt.Sprintf(".%d", i)
			}
			if os.MkdirAll(filepath.Dir(dst), 0o755) == nil {
				_ = os.Rename(p, dst)
			}
			return nil
		})
		_ = os.RemoveAll(tmp)
		_ = os.Remove(cab)
	}
	// the table streams are database internals, not installed files
	streams, _ := filepath.Glob(filepath.Join(dir, "!*"))
	for _, s := range streams {
		_ = os.Remove(s)
	}
}

// helperCommand builds the command for an external unpacker. When bubblewrap is
// installed (and XENOLITH_SANDBOX is not "off") the helper runs inside it: the host
// filesystem read-only, only its output directory writable, a private /tmp, no
// network and new namespaces for everything else, ended with the scan. Without
// bubblewrap it runs directly, as before, with an empty environment.
func (r *Result) helperCommand(ctx context.Context, workdir string, ro []string, bin string, args ...string) *exec.Cmd {
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + workdir, "LC_ALL=C"}
	if bw := r.Helpers["bwrap"]; bw != "" && os.Getenv("XENOLITH_SANDBOX") != "off" {
		// Order matters: the private /tmp goes on first, then the inputs (read-only)
		// and the output directory are bound back on top of it, since extraction
		// trees and downloads usually live under /tmp.
		full := []string{"--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"}
		if strings.HasPrefix(bin, "/tmp/") { // a tool installed under /tmp (a scratch venv) stays visible
			root := filepath.Dir(bin)
			if filepath.Base(root) == "bin" {
				root = filepath.Dir(root)
			}
			ro = append(ro, root)
		}
		for _, p := range ro {
			full = append(full, "--ro-bind", p, p)
		}
		full = append(full, "--bind", workdir, workdir,
			"--unshare-all", "--die-with-parent", "--new-session",
			"--chdir", workdir, "--", bin)
		cmd := exec.CommandContext(ctx, bw, append(full, args...)...)
		cmd.Env = env
		return cmd
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = workdir
	cmd.Env = env
	return cmd
}

// HelperCommand runs an external program the way the unpacking helpers run: in the
// bubblewrap sandbox when it is available (read-only host, no network, only workdir
// writable), with an empty environment apart from PATH and HOME=workdir.
// ro lists paths the program reads (bound read-only into the sandbox).
func (r *Result) HelperCommand(ctx context.Context, workdir string, ro []string, bin string, args ...string) *exec.Cmd {
	return r.helperCommand(ctx, workdir, ro, bin, args...)
}

// peHoldsArchive asks 7-Zip whether a Windows program carries an archive it can
// open (in a resource, an overlay or appended): the technical listing names a
// type other than the executable formats. Without 7-Zip the answer is no.
func (r *Result) peHoldsArchive(p, dir string) bool {
	bin := r.Helpers["7z"]
	if bin == "" {
		return false
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, _ := r.helperCommand(ctx, dir, []string{abs}, bin, "l", "-slt", "-p", "-bd", abs).CombinedOutput()
	for _, line := range strings.Split(string(out), "\n") {
		t, ok := strings.CutPrefix(strings.TrimSpace(line), "Type = ")
		if !ok {
			continue
		}
		switch strings.TrimSpace(t) {
		case "PE", "COFF", "TE", "ELF", "MachO", "":
		default:
			return true
		}
	}
	return false
}

// Helpers that are installed but too old to open what the scanner hands them.
// 7-Zip reads DMGs compressed with XZ (ULMO), and ZIP, SquashFS and RPM archives
// compressed with Zstandard, from 24.01. innoextract 1.9, its last release, reads
// Inno Setup only up to 6.0.5; the unreleased 1.10 built from upstream source
// reads up to 6.3.3.
var (
	min7z          = [2]int{24, 1}
	minInnoextract = [2]int{1, 10}
	re7zVersion    = regexp.MustCompile(`7-Zip(?:\s+\([a-z]\))?(?:\s+\[\d+\])?\s+(\d+)\.(\d+)`)
	reInnoVersion  = regexp.MustCompile(`innoextract\s+(\d+)\.(\d+)(\S*)`)
	reInnoReads    = regexp.MustCompile(`Inno Setup [\d.]+ to (\d+(?:\.\d+)*)`)
)

// HelperCheck is what an installed helper says about its own version.
type HelperCheck struct {
	Version string // as reported, "" when it could not be read
	Reads   string // innoextract: the newest Inno Setup it reads
	Warning string // what this version cannot open; "" when it is recent enough
}

// CheckHelper runs an installed 7-Zip or innoextract to read its version. Other
// helpers, and helpers that do not answer, give an empty check.
func CheckHelper(name, path string) HelperCheck {
	if path == "" || (name != "7z" && name != "innoextract") {
		return HelperCheck{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var args []string
	if name == "innoextract" {
		args = []string{"--version"}
	}
	out, _ := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if name == "7z" {
		return check7z(string(out))
	}
	return checkInnoextract(string(out))
}

func older(v, min [2]int) bool { return v[0] < min[0] || (v[0] == min[0] && v[1] < min[1]) }

func check7z(out string) HelperCheck {
	m := re7zVersion.FindStringSubmatch(out)
	if m == nil {
		return HelperCheck{}
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	c := HelperCheck{Version: m[1] + "." + m[2]}
	if older([2]int{major, minor}, min7z) {
		c.Warning = fmt.Sprintf("7-Zip %s is older than %d.%02d: DMGs compressed with XZ (ULMO), and ZIP, SquashFS and RPM archives compressed with Zstandard, won't open",
			c.Version, min7z[0], min7z[1])
	}
	return c
}

func checkInnoextract(out string) HelperCheck {
	m := reInnoVersion.FindStringSubmatch(out)
	if m == nil {
		return HelperCheck{}
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	c := HelperCheck{Version: m[1] + "." + m[2] + m[3]}
	if r := reInnoReads.FindStringSubmatch(out); r != nil {
		c.Reads = r[1]
	}
	if older([2]int{major, minor}, minInnoextract) {
		reads := c.Reads
		if reads == "" {
			reads = "an older version"
		}
		c.Warning = fmt.Sprintf("innoextract %s reads Inno Setup only up to %s, so installers made with later versions won't open; innoextract %d.%d (unreleased, built from upstream source) reads up to 6.3.3",
			c.Version, reads, minInnoextract[0], minInnoextract[1])
	}
	return c
}
