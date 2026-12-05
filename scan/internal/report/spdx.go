package report

import (
	"fmt"
	"strings"
	"time"
)

// SPDX writes the same public content as the CycloneDX submission as an SPDX 3.0.1
// document (JSON-LD): the product as a package with the artifact's hash, each kept
// component as a package, and one "contains" relationship. The relationship is
// marked incomplete: a scan shows what is present, never that something is absent.
// No file paths and no evidence strings, as in the submission.
func SPDX(s *Scan) map[string]any {
	base := "urn:xenolith:" + uuid4() + ":"
	ci := "_:creationinfo"
	tool := base + "tool"
	agent := base + "agent"
	product := base + "product"
	supplier := base + "supplier"
	sbom := base + "sbom"
	doc := base + "document"
	graph := []any{
		map[string]any{"type": "CreationInfo", "@id": ci, "specVersion": "3.0.1",
			"created": time.Now().UTC().Format("2006-01-02T15:04:05Z"), "createdBy": []string{agent}, "createdUsing": []string{tool}},
		map[string]any{"type": "SoftwareAgent", "spdxId": agent, "creationInfo": ci, "name": s.Tool},
		map[string]any{"type": "Tool", "spdxId": tool, "creationInfo": ci, "name": strings.TrimSpace(s.Tool + " " + s.ToolVersion)},
	}
	elements := []string{agent, tool}
	if s.Supplier != "" {
		graph = append(graph, map[string]any{"type": "Organization", "spdxId": supplier, "creationInfo": ci, "name": s.Supplier})
		elements = append(elements, supplier)
	}
	prod := map[string]any{"type": "software_Package", "spdxId": product, "creationInfo": ci, "name": nonEmpty(s.Product, s.Artifact),
		"software_primaryPurpose": spdxPurpose(s.ProductType)}
	if s.Version != "" {
		prod["software_packageVersion"] = s.Version
	}
	if s.Supplier != "" {
		prod["suppliedBy"] = supplier
	}
	if s.ArtifactSHA256 != "" {
		prod["verifiedUsing"] = []any{map[string]any{"type": "Hash", "algorithm": "sha256", "hashValue": strings.ToLower(s.ArtifactSHA256)}}
	}
	if s.CPE != "" {
		prod["externalIdentifier"] = []any{map[string]any{"type": "ExternalIdentifier", "externalIdentifierType": "cpe23", "identifier": s.CPE}}
	}
	graph = append(graph, prod)
	elements = append(elements, product)
	var contained []string
	sub := Submission(s)
	for i, c := range sub.Components {
		id := fmt.Sprintf("%sc%d", base, i+1)
		name := c.Name
		if c.Group != "" {
			name = c.Group + ":" + c.Name
		}
		pkg := map[string]any{"type": "software_Package", "spdxId": id, "creationInfo": ci, "name": name,
			"software_primaryPurpose": spdxPurpose(c.Type)}
		if c.Version != "" {
			pkg["software_packageVersion"] = c.Version
		}
		if c.PURL != "" {
			pkg["software_packageUrl"] = c.PURL
		}
		if c.CPE != "" {
			pkg["externalIdentifier"] = []any{map[string]any{"type": "ExternalIdentifier", "externalIdentifierType": "cpe23", "identifier": c.CPE}}
		}
		for _, p := range c.Properties {
			if p.Name == "xenolith:confidence" || p.Name == "xenolith:found_by" {
				pkg["comment"] = strings.TrimSpace(fmt.Sprint(pkg["comment"], " ", p.Name, "=", p.Value))
			}
		}
		if cm, ok := pkg["comment"].(string); ok {
			pkg["comment"] = strings.TrimPrefix(cm, "<nil> ")
		}
		graph = append(graph, pkg)
		elements = append(elements, id)
		contained = append(contained, id)
	}
	if len(contained) > 0 {
		rel := base + "rel-contains"
		graph = append(graph, map[string]any{"type": "Relationship", "spdxId": rel, "creationInfo": ci, "from": product,
			"relationshipType": "contains", "to": contained, "completeness": "incomplete"})
		elements = append(elements, rel)
	}
	graph = append(graph,
		map[string]any{"type": "software_Sbom", "spdxId": sbom, "creationInfo": ci, "rootElement": []string{product},
			"element": elements, "software_sbomType": []string{"analyzed"}},
		map[string]any{"type": "SpdxDocument", "spdxId": doc, "creationInfo": ci, "name": nonEmpty(s.Product, s.Artifact) + " (xenolith-scan)",
			"rootElement": []string{sbom}, "element": append(append([]string{}, elements...), sbom), "profileConformance": []string{"core", "software"}})
	return map[string]any{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph}
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// spdxPurpose maps a CycloneDX component or product type to SPDX's purpose vocabulary.
func spdxPurpose(t string) string {
	switch t {
	case "application", "framework", "library", "container", "firmware", "device", "operatingSystem", "file":
		if t == "operatingSystem" {
			return "operatingSystem"
		}
		return t
	case "operating-system":
		return "operatingSystem"
	case "platform":
		return "framework"
	}
	return "other"
}
