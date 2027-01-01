package imagescan

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/zontaggio/lighter/internal/store"
)

var licenseID = regexp.MustCompile(`^[a-zA-Z0-9.+-]{1,64}$`)

// SBOM only emits package metadata. Image configuration and layer history can contain secrets.
func SBOM(format, image string, packages []any) Fields {
	stamp := store.Now().UTC().Format(time.RFC3339)
	id := uuid.NewString()
	items, links := []Fields{}, []Fields{}
	for _, raw := range packages {
		p, ok := raw.(Fields)
		if !ok {
			continue
		}
		name, version, purl := store.String(p["name"]), store.String(p["version"]), store.String(p["purl"])
		var names []string
		var licenses []Fields
		for _, l := range list(p["licenses"]) {
			v := store.String(l)
			licenses = append(licenses, Fields{"license": Fields{"name": v}})
			if !slices.Contains(names, v) {
				names = append(names, v)
			}
		}
		if format == "cyclonedx" {
			item := Fields{"name": name, "type": "library", "bom-ref": "package-" + store.String(p["id"])}
			if version != "" {
				item["version"] = version
			}
			if purl != "" {
				item["purl"] = purl
			}
			if len(licenses) > 0 {
				item["licenses"] = licenses
			}
			items = append(items, item)
			continue
		}
		ref := fmt.Sprintf("SPDXRef-Package-%d", len(items)+1)
		expr := "NOASSERTION"
		if len(names) > 0 && !slices.ContainsFunc(names, func(s string) bool { return !licenseID.MatchString(s) }) {
			expr = strings.Join(names, " AND ")
		}
		item := Fields{"name": name, "SPDXID": ref, "filesAnalyzed": false, "downloadLocation": "NOASSERTION", "licenseConcluded": "NOASSERTION", "licenseDeclared": expr, "copyrightText": "NOASSERTION"}
		if version != "" {
			item["versionInfo"] = version
		}
		if purl != "" {
			item["externalRefs"] = []Fields{{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}}
		}
		items = append(items, item)
		links = append(links, Fields{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": ref})
	}
	if format == "cyclonedx" {
		return Fields{"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + id, "version": 1, "components": items,
			"metadata": Fields{"timestamp": stamp, "tools": Fields{"components": []Fields{{"type": "application", "name": "Lighter"}}}, "component": Fields{"type": "container", "bom-ref": "image", "name": image}}}
	}
	return Fields{"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": image, "documentNamespace": "https://coolify.io/spdx/" + id, "creationInfo": Fields{"created": stamp, "creators": []string{"Tool: Lighter"}}, "packages": items, "relationships": links}
}
