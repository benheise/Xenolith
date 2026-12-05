package report

import (
	"fmt"
	"html"
	"sort"
	"strings"

	"github.com/benheise/Xenolith/scan/internal/detect"
	"github.com/benheise/Xenolith/scan/internal/fingerprint"
)

// Local-only sections of report.html. None of this goes into the submission.

// cryptoLibraries are the components that implement cryptography: the "CBOM-lite"
// view of what protects the product's traffic and data, by library and version.
var cryptoLibraries = map[string]string{
	"openssl": "TLS, X.509, general cryptography", "libressl": "TLS, general cryptography", "boringssl": "TLS (Google's OpenSSL fork)",
	"mbedtls": "TLS, X.509 (embedded)", "wolfssl": "TLS (embedded)", "gnutls": "TLS", "nss": "TLS, X.509 (Mozilla)",
	"libgcrypt": "general cryptography (GnuPG)", "nettle": "general cryptography", "libsodium": "modern primitives (NaCl)",
	"libssh": "SSH", "libssh2": "SSH client", "openssh": "SSH", "dropbear": "SSH (embedded)", "krb5": "Kerberos",
	"cyrus-sasl": "authentication (SASL)", "bouncycastle": "Java/.NET cryptography", "bcprov-jdk18on": "Java cryptography",
	"bcprov-jdk15on": "Java cryptography", "strongswan": "IPsec", "openvpn": "VPN", "gnupg": "OpenPGP",
}

func cryptoSection(s *Scan) string {
	var rows []detect.Component
	for _, c := range s.Components {
		if _, ok := cryptoLibraries[strings.ToLower(c.Name)]; ok {
			rows = append(rows, c)
		}
	}
	if len(rows) == 0 {
		return ""
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name+rows[i].Version < rows[j].Name+rows[j].Version })
	var b strings.Builder
	b.WriteString(`<h2>Cryptography (local only)</h2><p class="note">The libraries that implement cryptography in this artifact, ` +
		`a starting point for a cryptographic bill of materials: which code protects traffic and data, at which version. ` +
		`Algorithms and key sizes in use are not determined by a static scan.</p>`)
	b.WriteString("<table><tr><th>Library</th><th>Version</th><th>Role</th><th>Confidence</th><th>Where</th></tr>")
	for _, c := range rows {
		where := ""
		if len(c.Locations) > 0 {
			where = c.Locations[0]
			if len(c.Locations) > 1 {
				where += fmt.Sprintf(" (+%d)", len(c.Locations)-1)
			}
		}
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%.2f</td><td><code>%s</code></td></tr>",
			html.EscapeString(c.Name), html.EscapeString(orNone(c.Version)), html.EscapeString(cryptoLibraries[strings.ToLower(c.Name)]),
			c.Confidence, html.EscapeString(where))
	}
	b.WriteString("</table>")
	return b.String()
}

func orNone(v string) string {
	if v == "" {
		return "(no version)"
	}
	return v
}

// hintSections renders the exposure hints the detection layer collected: which
// programs load each component's library, which of those a service starts, and how
// the programs were hardened. Static facts only; nothing here says code is reachable.
func hintSections(s *Scan) string {
	if len(s.Files) == 0 {
		return ""
	}
	return loadedBySection(s) + hardeningSection(s)
}

// serviceFor returns the unit or init script that starts the program at location,
// matching the absolute path the definition names against the end of the location.
func serviceFor(s *Scan, location string) string {
	for exe, unit := range s.Services {
		if strings.HasSuffix(location, exe) {
			return unit
		}
	}
	return ""
}

func shortList(items []string, max int) string {
	sort.Strings(items)
	if len(items) > max {
		return strings.Join(items[:max], ", ") + fmt.Sprintf(" (+%d)", len(items)-max)
	}
	return strings.Join(items, ", ")
}

func baseName(location string) string {
	if i := strings.LastIndexAny(location, "/!"); i >= 0 {
		return location[i+1:]
	}
	return location
}

func loadedBySection(s *Scan) string {
	byLoc := map[string]fingerprint.FileInfo{}
	users := map[string][]fingerprint.FileInfo{} // soname -> programs and libraries that load it
	for _, f := range s.Files {
		byLoc[f.Location] = f
		for _, n := range f.Needed {
			users[n] = append(users[n], f)
		}
	}
	var b strings.Builder
	rows := 0
	for _, c := range s.Components {
		for _, loc := range c.Locations {
			f, ok := byLoc[loc]
			if !ok {
				continue
			}
			var loaders, services []string
			how := "built into the program"
			if f.Soname != "" {
				how = "shared library " + f.Soname
				for _, u := range users[f.Soname] {
					loaders = append(loaders, baseName(u.Location))
					if unit := serviceFor(s, u.Location); unit != "" {
						services = append(services, baseName(u.Location)+" ("+baseName(unit)+")")
					}
				}
			} else if unit := serviceFor(s, f.Location); unit != "" {
				services = append(services, baseName(f.Location)+" ("+baseName(unit)+")")
			}
			if rows == 0 {
				b.WriteString(`<h2>Where components load (local only)</h2><p class="note">For each component found in an ELF file: ` +
					`the programs and libraries that name it as a dependency, and which of those a systemd unit or init script starts. ` +
					`A starting point for triage: a library loaded by a network service matters sooner than one no program loads. ` +
					`Dependencies opened at run time with dlopen are not listed.</p>`)
				b.WriteString("<table><tr><th>Component</th><th>Version</th><th>File</th><th>How</th><th>Loaded by</th><th>Started by a service</th></tr>")
			}
			rows++
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>",
				html.EscapeString(c.Name), html.EscapeString(orNone(c.Version)), html.EscapeString(loc), html.EscapeString(how),
				html.EscapeString(orDash(shortList(loaders, 8))), html.EscapeString(orDash(shortList(services, 8))))
		}
	}
	if rows > 0 {
		b.WriteString("</table>")
	}
	return b.String()
}

func orDash(v string) string {
	if v == "" {
		return "-"
	}
	return v
}

func hardeningSection(s *Scan) string {
	var progs []fingerprint.FileInfo
	for _, f := range s.Files {
		if f.Exec {
			progs = append(progs, f)
		}
	}
	if len(progs) == 0 {
		return ""
	}
	count := func(ok func(fingerprint.FileInfo) bool) int {
		n := 0
		for _, f := range progs {
			if ok(f) {
				n++
			}
		}
		return n
	}
	var b strings.Builder
	b.WriteString(`<h2>Program hardening (local only)</h2><p class="note">Compiler and linker protections on the ELF programs in this artifact, ` +
		`read from their headers the way checksec does. Fortify is counted only where a program imports a checked function.</p>`)
	fmt.Fprintf(&b, "<table><tr><th>Protection</th><th>Programs with it</th></tr>")
	for _, row := range []struct {
		name string
		ok   func(fingerprint.FileInfo) bool
	}{
		{"Position-independent (PIE)", func(f fingerprint.FileInfo) bool { return f.PIE }},
		{"Full RELRO", func(f fingerprint.FileInfo) bool { return f.RELRO == "full" }},
		{"Non-executable stack (NX)", func(f fingerprint.FileInfo) bool { return f.NX }},
		{"Stack canary", func(f fingerprint.FileInfo) bool { return f.Canary }},
		{"Fortify source", func(f fingerprint.FileInfo) bool { return f.Fortify }},
		{"Statically linked", func(f fingerprint.FileInfo) bool { return f.Static }},
	} {
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%d of %d</td></tr>", row.name, count(row.ok), len(progs))
	}
	b.WriteString("</table>")
	var weak []string
	for _, f := range progs {
		unit := serviceFor(s, f.Location)
		if unit == "" {
			continue
		}
		var miss []string
		if !f.PIE {
			miss = append(miss, "PIE")
		}
		if !f.NX {
			miss = append(miss, "NX")
		}
		if f.RELRO != "full" {
			miss = append(miss, "full RELRO")
		}
		if !f.Canary {
			miss = append(miss, "canary")
		}
		if len(miss) > 0 {
			weak = append(weak, fmt.Sprintf("<tr><td><code>%s</code></td><td>%s</td><td>%s</td></tr>",
				html.EscapeString(f.Location), html.EscapeString(baseName(unit)), html.EscapeString(strings.Join(miss, ", "))))
		}
	}
	if len(weak) > 0 {
		sort.Strings(weak)
		b.WriteString("<p>Programs a service starts that lack a protection:</p><table><tr><th>Program</th><th>Service</th><th>Missing</th></tr>")
		if len(weak) > 40 {
			weak = append(weak[:40], fmt.Sprintf("<tr><td colspan=\"3\">(+%d more)</td></tr>", len(weak)-40))
		}
		b.WriteString(strings.Join(weak, ""))
		b.WriteString("</table>")
	}
	return b.String()
}
