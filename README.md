# Pluxum Module Catalog

Static module catalog and Ed25519-signed safety list for [Pluxum](https://github.com/Pluxum/pluxum),
published to **`https://registry.pluxum.dev`**.

The registry stores **no tarballs and runs no backend**: Pluxum instances read static metadata from
this registry and download module packages directly from npm, verifying integrity and provenance
independently before installation.

## Endpoints

| Path | Description |
| --- | --- |
| `GET /index.json` | Full catalog index (`format: 1`, `generatedAt`, `items`) |
| `GET /plugins/<id>.json` | Module detail, capabilities, version list, advisories, and sanitized README HTML |
| `GET /safety-list.jws` | Ed25519-signed safety list (`application/jose`) with recalls and approved tarballs |

## Repository Structure

- `packages/<module-id>.json` — one manifest per listed module (`id`, `package`, `repositoryId`, `ownerId`, `repositoryUrl`, `status`, `watchFrom`, `approved[]`, `rejected[]`).
- `advisories/PXA-<NNNN>.json` — one file per recall (`abandoned`, `vulnerable`, `blocked`, `malicious`).
- `src/` — PR verification (`check-pr.ts`) and static build + signing pipeline (`build.ts`).

## Listing a Module

1. Publish your module to npm with **provenance** (e.g. GitHub Actions trusted publishing with `id-token: write`).
2. Fork this repository and add `packages/<your-module-id>.json` with your module's GitHub numeric `repositoryId`, `ownerId`, and initial `approved` version entry.
3. Open a Pull Request. The automated review workflow downloads the tarball, verifies Sigstore provenance, inspects declared capabilities and SQL migrations, checks OSV, and posts a review report.
4. Once a maintainer merges the PR, the next publish run deploys the updated catalog and signed safety list.

Subsequent patch/minor upgrades that keep the same repository, owner, publisher, capabilities, browser code status and clean SQL are listed automatically during the 30-minute poll. Upgrades that expand capabilities or trigger any hold rule open a review PR for manual approval.

## No Review Badge, Only Warnings

The catalog does not label modules as reviewed, and listing one is not a promise about its code. An `approved`
entry admits a first release, or one that tripped a hold rule. Releases with known problems get a safety advisory.

To flag one, add `advisories/PXA-<NNNN>.json` and push to `main`:

```json
{
	"id": "PXA-0001",
	"package": "some-module",
	"versions": "<=1.2.0",
	"level": "vulnerable",
	"reason": { "zh-CN": "任何人都能删别人的留言", "en": "Anyone can delete any entry" },
	"publishedAt": "2026-12-27T00:00:00.000Z"
}
```

| Level | What Pluxum instances do |
| --- | --- |
| `abandoned` | Show a notice and the suggested replacement |
| `vulnerable` | Warn admins and show the fixed version |
| `blocked` | Refuse installs and upgrades to the affected versions |
| `malicious` | Refuse installs and stop installed copies |

Versions that OSV lists are flagged by the publish run itself: malware as `blocked` (never listed, with an Issue
to confirm it), a known vulnerability as `vulnerable` (still listed). To dismiss a false positive, set
`withdrawnAt` on the advisory, or list the OSV id in that version's `acceptedVulns`. OSV is asked about the module
package itself, not about the dependencies bundled inside it.

## Reporting a Module

Open an Issue in this repository (or use GitHub Security Advisories for sensitive reports) with the npm package name, affected version range, and details.
