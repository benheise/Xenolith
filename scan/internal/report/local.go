package report

import (
	"fmt"
	"html"
	"sort"
	"strings"

	"github.com/benheise/Xenolith/scan/internal/detect"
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

// hintSections renders the exposure hints the detection layer collects (filled in
// by a later pass: which binaries load a component, hardening of the executables).
func hintSections(s *Scan) string { return "" }
