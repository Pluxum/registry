import { createHash } from 'node:crypto'
import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises'
import { basename, resolve } from 'node:path'
import {
	signSafetyList,
	type NpmRegistryClient,
	type PluginAdvisoryLevel,
	type SafetyListKey,
	type SigstoreVerify,
} from '@pluxum/runtime'
import semver from 'semver'
import { z } from 'zod'
import { inspectVersion, reasonsToHold } from './inspect.ts'
import { findVulnerabilities, type FetchLike, type Vulnerability } from './osv.ts'
import { README_MAX, renderReadme } from './readme.ts'
import {
	ADVISORY_LEVELS,
	AdvisoryFileSchema,
	InspectionCacheFileSchema,
	MarketIndexSchema,
	MarketPluginDetailSchema,
	PackageManifestSchema,
	type AdvisoryFile,
	type ApprovedRelease,
	type CachedInspection,
	type Finding,
	type InspectionCacheFile,
	type MarketEntry,
	type MarketIndex,
	type MarketPluginDetail,
	type PackageManifest,
	type PublishedAdvisory,
} from './schema.ts'

export const DAY_MS = 24 * 60 * 60 * 1000
export const LIST_LIFETIME_MS = 30 * DAY_MS
const MAX_NEW_VERSIONS_PER_PACKAGE = 20
const REASON_MAX = 2000

const PackumentSchema = z.object({
	versions: z
		.record(
			z.string(),
			z
				.object({
					deprecated: z.union([z.string(), z.boolean()]).optional(),
					dist: z.object({ integrity: z.string().optional() }).optional(),
				})
				.loose(),
		)
		.default({}),
	time: z.record(z.string(), z.unknown()).default({}),
})

export interface RepoState {
	readonly packages: readonly PackageManifest[]
	readonly advisories: readonly AdvisoryFile[]
}

export interface HeldReviewItem {
	readonly id: string
	readonly package: string
	readonly version: string
	readonly integrity: string
	readonly previousVersion: string | null
	readonly findings: readonly Finding[]
	readonly repositoryUrl: string | null
	readonly repositoryId: string | null
	readonly ownerId: string | null
	readonly publisher: string | null
	readonly destructiveSql: boolean
	readonly capabilities: CachedInspection['capabilities']
	readonly suggestedApproved: ApprovedRelease
}

export interface BuildMeta {
	readonly generatedAt: string
	readonly pluginCount: number
	readonly advisoryCount: number
	readonly reviewedCount: number
	readonly safetyListResigned: boolean
	readonly safetyListSequence: number | null
	readonly heldReviews: readonly HeldReviewItem[]
	readonly newAdvisories: readonly AdvisoryFile[]
	readonly warnings: readonly string[]
}

export interface BuildOptions {
	readonly repoDir: string
	readonly outDir: string
	readonly cacheFile?: string
	readonly liveUrl?: string
	readonly registryUrl?: string
	readonly signingKey?: SafetyListKey
	readonly allowUnsigned?: boolean
	readonly registry: NpmRegistryClient
	readonly verify: SigstoreVerify
	readonly fetch: FetchLike
	readonly now?: () => number
}

interface LiveSafetyList {
	readonly jws: string
	readonly kid: string | undefined
	readonly sequence: number
	readonly issuedAt: string
	readonly advisories: readonly unknown[]
	readonly reviewed: readonly { package: string; version: string; integrity: string }[]
}

interface LiveSnapshot {
	readonly index: MarketIndex | null
	readonly safetyList: LiveSafetyList | null
	readonly fetchPlugin: (id: string) => Promise<MarketPluginDetail | null>
}

interface EvaluatedVersion {
	readonly version: string
	readonly integrity: string
	readonly inspection: CachedInspection
	readonly deprecated: string | null
	readonly reviewed: boolean
}

const severity = (level: PluginAdvisoryLevel) => ADVISORY_LEVELS.indexOf(level)
const blocksInstall = (level: PluginAdvisoryLevel | null) =>
	level === 'blocked' || level === 'malicious'

const sha256 = (value: unknown) =>
	createHash('sha256').update(JSON.stringify(value)).digest('hex')

/** Newest first; stable releases before pre-releases. */
export function compareVersionsDesc(a: string, b: string): number {
	const aPre = Number(semver.prerelease(a) !== null)
	const bPre = Number(semver.prerelease(b) !== null)
	return aPre - bPre || semver.rcompare(a, b)
}

function toPublishedAdvisory(file: AdvisoryFile): PublishedAdvisory {
	return {
		id: file.id,
		package: file.package,
		versions: file.versions,
		level: file.level,
		reason: file.reason,
		...(file.fixedIn === undefined ? {} : { fixedIn: file.fixedIn }),
		...(file.replacement === undefined ? {} : { replacement: file.replacement }),
		...(file.url === undefined ? {} : { url: file.url }),
		publishedAt: file.publishedAt,
	}
}

function affectsVersion(advisory: PublishedAdvisory, version: string): boolean {
	return semver.satisfies(version, advisory.versions, { includePrerelease: true })
}

function worstAdvisory(
	advisories: readonly PublishedAdvisory[],
	version: string,
): PluginAdvisoryLevel | null {
	return advisories
		.filter((item) => affectsVersion(item, version))
		.map((item) => item.level)
		.reduce<PluginAdvisoryLevel | null>(
			(worst, level) => (worst === null || severity(level) > severity(worst) ? level : worst),
			null,
		)
}

async function listJsonFiles(dir: string): Promise<string[]> {
	try {
		const entries = await readdir(dir, { withFileTypes: true })
		return entries
			.filter((entry) => entry.isFile() && entry.name.endsWith('.json'))
			.map((entry) => resolve(dir, entry.name))
			.toSorted()
	} catch (error) {
		if (error instanceof Error && 'code' in error && error.code === 'ENOENT') return []
		throw error
	}
}

/** Reads and validates all `packages/*.json` and `advisories/*.json` files in `repoDir`. */
export async function loadRepoState(repoDir: string): Promise<RepoState> {
	const packageFiles = await listJsonFiles(resolve(repoDir, 'packages'))
	const advisoryFiles = await listJsonFiles(resolve(repoDir, 'advisories'))

	const packages: PackageManifest[] = []
	const seenPackages = new Map<string, string>()
	for (const file of packageFiles) {
		const raw: unknown = JSON.parse(await readFile(file, 'utf8'))
		const parsed = PackageManifestSchema.parse(raw)
		const expectedName = `${parsed.id}.json`
		if (basename(file) !== expectedName) {
			throw new Error(`Package file ${basename(file)} must match id "${parsed.id}" (${expectedName})`)
		}
		const duplicate = seenPackages.get(parsed.package)
		if (duplicate !== undefined) {
			throw new Error(
				`Package "${parsed.package}" is declared in both packages/${duplicate}.json and packages/${parsed.id}.json`,
			)
		}
		seenPackages.set(parsed.package, parsed.id)
		const approvedVersions = new Set<string>()
		for (const release of parsed.approved) {
			if (approvedVersions.has(release.version)) {
				throw new Error(`Duplicate approved version ${release.version} in packages/${parsed.id}.json`)
			}
			approvedVersions.add(release.version)
		}
		const rejectedVersions = new Set<string>()
		for (const release of parsed.rejected) {
			if (rejectedVersions.has(release.version)) {
				throw new Error(`Duplicate rejected version ${release.version} in packages/${parsed.id}.json`)
			}
			if (approvedVersions.has(release.version)) {
				throw new Error(
					`Version ${release.version} cannot be both approved and rejected in packages/${parsed.id}.json`,
				)
			}
			rejectedVersions.add(release.version)
		}
		packages.push(parsed)
	}

	const advisories: AdvisoryFile[] = []
	for (const file of advisoryFiles) {
		const raw: unknown = JSON.parse(await readFile(file, 'utf8'))
		const parsed = AdvisoryFileSchema.parse(raw)
		const expectedName = `${parsed.id}.json`
		if (basename(file) !== expectedName) {
			throw new Error(
				`Advisory file ${basename(file)} must match id "${parsed.id}" (${expectedName})`,
			)
		}
		advisories.push(parsed)
	}

	return { packages, advisories }
}

async function loadInspectionCache(cacheFile?: string): Promise<Map<string, CachedInspection>> {
	if (!cacheFile) return new Map()
	try {
		const parsed = InspectionCacheFileSchema.parse(JSON.parse(await readFile(cacheFile, 'utf8')))
		return new Map(Object.entries(parsed.entries))
	} catch {
		return new Map()
	}
}

async function saveInspectionCache(
	cacheFile: string,
	cache: ReadonlyMap<string, CachedInspection>,
): Promise<void> {
	const payload: InspectionCacheFile = {
		format: 1,
		entries: Object.fromEntries([...cache.entries()].toSorted(([a], [b]) => a.localeCompare(b))),
	}
	await mkdir(resolve(cacheFile, '..'), { recursive: true })
	await writeFile(cacheFile, `${JSON.stringify(payload, null, '\t')}\n`)
}

function decodeUnverifiedJws(jws: string): LiveSafetyList | null {
	try {
		const [headerB64, payloadB64] = jws.trim().split('.')
		if (!headerB64 || !payloadB64) return null
		const header = z
			.object({ kid: z.string().optional() })
			.parse(JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')))
		const payload = z
			.object({
				sequence: z.int().positive(),
				issuedAt: z.string(),
				advisories: z.array(z.unknown()).default([]),
				reviewed: z
					.array(
						z.object({
							package: z.string(),
							version: z.string(),
							integrity: z.string(),
						}),
					)
					.default([]),
			})
			.parse(JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')))
		return {
			jws: jws.trim(),
			kid: header.kid,
			sequence: payload.sequence,
			issuedAt: payload.issuedAt,
			advisories: payload.advisories,
			reviewed: payload.reviewed,
		}
	} catch {
		return null
	}
}

async function loadLiveSnapshot(
	liveUrl: string | undefined,
	fetchImpl: FetchLike,
): Promise<LiveSnapshot> {
	if (!liveUrl) {
		return { index: null, safetyList: null, fetchPlugin: async () => null }
	}
	const base = liveUrl.endsWith('/') ? liveUrl : `${liveUrl}/`
	const getText = async (path: string): Promise<string | null> => {
		try {
			const response = await fetchImpl(new URL(path, base), {
				headers: { 'user-agent': 'pluxum-registry' },
				signal: AbortSignal.timeout(10_000),
			})
			if (!response.ok) return null
			return await response.text()
		} catch {
			return null
		}
	}

	const [rawIndex, rawSafety] = await Promise.all([
		getText('index.json'),
		getText('safety-list.jws'),
	])
	let index: MarketIndex | null = null
	if (rawIndex !== null) {
		try {
			index = MarketIndexSchema.parse(JSON.parse(rawIndex))
		} catch {
			index = null
		}
	}
	const safetyList = rawSafety === null ? null : decodeUnverifiedJws(rawSafety)

	return {
		index,
		safetyList,
		async fetchPlugin(id: string): Promise<MarketPluginDetail | null> {
			const raw = await getText(`plugins/${encodeURIComponent(id)}.json`)
			if (raw === null) return null
			try {
				return MarketPluginDetailSchema.parse(JSON.parse(raw))
			} catch {
				return null
			}
		},
	}
}

async function fetchPackument(
	fetchImpl: FetchLike,
	registryUrl: string,
	packageName: string,
): Promise<z.infer<typeof PackumentSchema> | null> {
	const base = registryUrl.endsWith('/') ? registryUrl : `${registryUrl}/`
	const url = new URL(packageName.replace('/', '%2f'), base)
	const response = await fetchImpl(url, {
		headers: { accept: 'application/json', 'user-agent': 'pluxum-registry' },
		signal: AbortSignal.timeout(20_000),
	})
	if (response.status === 404) {
		await response.body?.cancel()
		return null
	}
	if (!response.ok) throw new Error(`npm answered ${response.status} for ${packageName}`)
	return PackumentSchema.parse(await response.json())
}

function nextAdvisoryNumber(advisories: readonly AdvisoryFile[]): number {
	let max = 0
	for (const item of advisories) {
		const match = /^PXA-(\d+)$/.exec(item.id)
		if (match) max = Math.max(max, Number(match[1]))
	}
	return max + 1
}

function padAdvisoryId(n: number): string {
	return `PXA-${String(n).padStart(4, '0')}`
}

const HEADERS_FILE = `/*
  Access-Control-Allow-Origin: *
  Access-Control-Allow-Methods: GET, HEAD, OPTIONS
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer

/index.json
  Content-Type: application/json; charset=utf-8
  Cache-Control: public, max-age=300, stale-while-revalidate=600

/plugins/*
  Content-Type: application/json; charset=utf-8
  Cache-Control: public, max-age=300, stale-while-revalidate=600

/safety-list.jws
  Content-Type: application/jose; charset=utf-8
  Cache-Control: public, max-age=300, stale-while-revalidate=600
`

function buildIndexHtml(pluginCount: number, generatedAt: string): string {
	return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Pluxum Plugin Registry</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 42rem; margin: 3rem auto; padding: 0 1.25rem; line-height: 1.6; color: #1f2937; }
    code { background: #f3f4f6; padding: 0.15rem 0.35rem; border-radius: 3px; font-size: 0.9em; }
    a { color: #0f62fe; }
    ul { padding-left: 1.25rem; }
    .meta { display: flex; flex-wrap: wrap; column-gap: 1.5rem; color: #6b7280; font-size: 0.9rem; }
  </style>
</head>
<body>
  <h1>Pluxum Plugin Registry</h1>
  <p>Static plugin catalogue and signed safety list for <a href="https://github.com/Pluxum/pluxum">Pluxum</a>. Plugin tarballs are downloaded directly from npm by each Pluxum host.</p>
  <ul>
    <li><a href="/index.json"><code>/index.json</code></a> &mdash; Plugin catalogue (${pluginCount} listed)</li>
    <li><code>/plugins/&lt;id&gt;.json</code> &mdash; Plugin details, capabilities, advisories, and README</li>
    <li><a href="/safety-list.jws"><code>/safety-list.jws</code></a> &mdash; Ed25519-signed safety list</li>
  </ul>
  <p class="meta">
    <span>Updated ${generatedAt}</span>
    <span>Source: <a href="https://github.com/Pluxum/registry">Pluxum/registry</a></span>
  </p>
</body>
</html>
`
}

/**
 * Builds the entire static registry (`index.json`, `plugins/<id>.json`, `safety-list.jws`,
 * `_headers`, `index.html`) from repository manifests, npm metadata, OSV advisories, and optional
 * live snapshot fallback.
 */
export async function buildRegistry(options: BuildOptions): Promise<BuildMeta> {
	const now = options.now ?? (() => Date.now())
	const registryUrl = options.registryUrl ?? 'https://registry.npmjs.org/'
	const [repo, cache, live] = await Promise.all([
		loadRepoState(options.repoDir),
		loadInspectionCache(options.cacheFile),
		loadLiveSnapshot(options.liveUrl, options.fetch),
	])

	const warnings: string[] = []
	const heldReviews: HeldReviewItem[] = []
	const newAdvisories: AdvisoryFile[] = []
	let nextPxa = nextAdvisoryNumber(repo.advisories)

	const activeAdvisoryFiles: AdvisoryFile[] = repo.advisories.filter(
		(item) => item.withdrawnAt === undefined,
	)
	const existingMalwareKeys = new Set(
		activeAdvisoryFiles
			.filter((item) => item.source !== undefined)
			.map((item) => `${item.package}@${item.versions}#${item.source}`),
	)

	const registerMalware = (packageName: string, version: string, vulns: readonly Vulnerability[]) => {
		for (const vuln of vulns) {
			if (!vuln.malicious) continue
			const key = `${packageName}@${version}#${vuln.id}`
			if (existingMalwareKeys.has(key)) continue
			existingMalwareKeys.add(key)
			const created: AdvisoryFile = {
				id: padAdvisoryId(nextPxa++),
				package: packageName,
				versions: version,
				level: 'blocked',
				reason: {
					'zh-CN': 'OSV 漏洞库将它列为恶意软件，等待人工确认',
					en: vuln.summary.slice(0, REASON_MAX) || 'Listed as malware by OSV, awaiting review',
				},
				url: `https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`,
				publishedAt: new Date(now()).toISOString(),
				source: vuln.id,
			}
			activeAdvisoryFiles.push(created)
			newAdvisories.push(created)
		}
	}

	const getInspection = async (
		packageName: string,
		version: string,
		integrityHint?: string,
	): Promise<CachedInspection> => {
		if (integrityHint) {
			const hit = cache.get(`${packageName}@${version}#${integrityHint}`)
			if (hit) return hit
		}
		const inspected = await inspectVersion(options.registry, options.verify, packageName, version)
		if (inspected.integrity) {
			cache.set(`${packageName}@${version}#${inspected.integrity}`, inspected)
		}
		return inspected
	}

	const fallbackPackages = new Set<string>()
	const pluginDetails = new Map<string, MarketPluginDetail>()
	const listedByPackage = new Map<string, { pkg: PackageManifest; versions: EvaluatedVersion[] }>()

	for (const pkg of repo.packages) {
		if (pkg.status !== 'active') continue
		try {
			const packument = await fetchPackument(options.fetch, registryUrl, pkg.package)
			if (packument === null) {
				warnings.push(`Package ${pkg.package} returned 404 on npm; omitting from index`)
				continue
			}

			const approvedByVersion = new Map(pkg.approved.map((item) => [item.version, item]))
			const rejectedVersions = new Set(pkg.rejected.map((item) => item.version))
			const watchFromMs = Date.parse(pkg.watchFrom)

			const publishedTime = (version: string): number => {
				const raw = packument.time[version]
				return typeof raw === 'string' ? Date.parse(raw) : Number.NaN
			}

			const approvedCandidates = pkg.approved
				.map((item) => item.version)
				.filter((version) => Object.hasOwn(packument.versions, version))

			const watchedCandidates = Object.keys(packument.versions)
				.filter((version) => {
					if (approvedByVersion.has(version) || rejectedVersions.has(version)) return false
					const ts = publishedTime(version)
					return Number.isFinite(ts) && ts > watchFromMs
				})
				.toSorted((a, b) => publishedTime(a) - publishedTime(b))
				.slice(0, MAX_NEW_VERSIONS_PER_PACKAGE)

			const candidateVersions = [...new Set([...approvedCandidates, ...watchedCandidates])].toSorted(
				(a, b) => {
					const ta = publishedTime(a)
					const tb = publishedTime(b)
					if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) return ta - tb
					return semver.compare(a, b)
				},
			)

			const listed: EvaluatedVersion[] = []
			for (const version of candidateVersions) {
				const meta = packument.versions[version]
				const integrityHint = meta?.dist?.integrity
				const deprecated =
					typeof meta?.deprecated === 'string' && meta.deprecated !== '' ? meta.deprecated : null

				const inspection = await getInspection(pkg.package, version, integrityHint)
				const vulns = await findVulnerabilities(options.fetch, pkg.package, version)
				registerMalware(pkg.package, version, vulns)

				const refusal: Finding | null =
					inspection.refusal ??
					(inspection.pluginId === pkg.id
						? null
						: { code: 'plugin-id-changed', detail: inspection.pluginId ?? undefined })
				if (refusal !== null) {
					warnings.push(
						`Refused ${pkg.package}@${version}: ${refusal.code}${refusal.detail ? ` (${refusal.detail})` : ''}`,
					)
					continue
				}

				const approved = approvedByVersion.get(version)
				if (approved !== undefined) {
					if (approved.integrity.trim() !== inspection.integrity.trim()) {
						warnings.push(
							`Integrity mismatch for approved ${pkg.package}@${version}: manifest has ${approved.integrity}, npm has ${inspection.integrity}`,
						)
						continue
					}
					const unaccepted = vulns.filter((v) => !approved.acceptedVulns.includes(v.id))
					if (unaccepted.length > 0) {
						const nonMalware = unaccepted.filter((v) => !v.malicious)
						if (nonMalware.length > 0) {
							heldReviews.push({
								id: pkg.id,
								package: pkg.package,
								version,
								integrity: inspection.integrity,
								previousVersion: listed.at(-1)?.version ?? null,
								findings: nonMalware.map((v) => ({ code: 'vulnerability', detail: v.id })),
								repositoryUrl: inspection.repositoryUrl,
								repositoryId: inspection.repositoryId,
								ownerId: inspection.ownerId,
								publisher: inspection.publisher,
								destructiveSql: inspection.destructiveSql,
								capabilities: inspection.capabilities,
								suggestedApproved: {
									...approved,
									acceptedVulns: [...new Set([...approved.acceptedVulns, ...nonMalware.map((v) => v.id)])],
								},
							})
						}
						continue
					}
					listed.push({
						version,
						integrity: inspection.integrity,
						inspection,
						deprecated,
						reviewed: true,
					})
					continue
				}

				// Auto-discovered version published after `watchFrom`
				const previous = listed.toSorted((a, b) => compareVersionsDesc(a.version, b.version))[0]
				const holdFindings: Finding[] = [
					...reasonsToHold(inspection, pkg, previous?.inspection),
					...vulns.map((v): Finding => ({ code: 'vulnerability', detail: v.id })),
				]
				if (holdFindings.length === 0) {
					listed.push({
						version,
						integrity: inspection.integrity,
						inspection,
						deprecated,
						reviewed: false,
					})
				} else if (!vulns.some((v) => v.malicious)) {
					heldReviews.push({
						id: pkg.id,
						package: pkg.package,
						version,
						integrity: inspection.integrity,
						previousVersion: previous?.version ?? null,
						findings: holdFindings,
						repositoryUrl: inspection.repositoryUrl,
						repositoryId: inspection.repositoryId,
						ownerId: inspection.ownerId,
						publisher: inspection.publisher,
						destructiveSql: inspection.destructiveSql,
						capabilities: inspection.capabilities,
						suggestedApproved: {
							version,
							integrity: inspection.integrity,
							reviewedAt: new Date(now()).toISOString(),
							acceptedVulns: vulns.map((v) => v.id),
						},
					})
				}
			}

			listedByPackage.set(pkg.package, { pkg, versions: listed })
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error)
			warnings.push(`Failed to check ${pkg.package} (${message}); falling back to live snapshot`)
			fallbackPackages.add(pkg.package)
			const liveDetail = await live.fetchPlugin(pkg.id)
			if (liveDetail !== null) {
				pluginDetails.set(pkg.id, liveDetail)
			}
		}
	}

	const publishedAdvisories = activeAdvisoryFiles
		.map(toPublishedAdvisory)
		.toSorted((a, b) => a.id.localeCompare(b.id))

	const advisoriesByPackage = new Map<string, PublishedAdvisory[]>()
	for (const adv of publishedAdvisories) {
		const group = advisoriesByPackage.get(adv.package)
		if (group) group.push(adv)
		else advisoriesByPackage.set(adv.package, [adv])
	}

	const reviewedReleases: { package: string; version: string; integrity: string }[] = []

	for (const [packageName, { pkg, versions }] of listedByPackage) {
		const pkgAdvisories = advisoriesByPackage.get(packageName) ?? []
		const usable = versions
			.filter((entry) => !blocksInstall(worstAdvisory(pkgAdvisories, entry.version)))
			.toSorted((a, b) => compareVersionsDesc(a.version, b.version))

		for (const entry of usable) {
			if (entry.reviewed) {
				reviewedReleases.push({
					package: packageName,
					version: entry.version,
					integrity: entry.integrity,
				})
			}
		}

		const [current] = usable
		if (!current) continue

		const { inspection } = current
		const repositoryUrl = inspection.repositoryUrl ?? pkg.repositoryUrl
		const html = renderReadme(
			{ source: inspection.readmeSource, directory: inspection.readmeDirectory },
			repositoryUrl,
		)
		const detail: MarketPluginDetail = {
			id: pkg.id,
			package: pkg.package,
			title: inspection.title,
			description: inspection.description,
			category: inspection.category,
			version: current.version,
			engine: inspection.engine,
			publishedAt: inspection.publishedAt,
			repositoryUrl,
			reviewed: current.reviewed,
			deprecated: current.deprecated,
			advisory: worstAdvisory(pkgAdvisories, current.version),
			publisher: inspection.publisher,
			capabilities: inspection.capabilities,
			hasBrowserCode: inspection.hasBrowserCode,
			totalBytes: inspection.totalBytes,
			versions: usable.map((entry) => ({
				version: entry.version,
				publishedAt: entry.inspection.publishedAt,
				reviewed: entry.reviewed,
				advisory: worstAdvisory(pkgAdvisories, entry.version),
			})),
			advisories: pkgAdvisories
				.map((adv) => ({ ...adv, affectsCurrent: affectsVersion(adv, current.version) }))
				.toSorted(
					(a, b) =>
						Number(b.affectsCurrent) - Number(a.affectsCurrent) ||
						severity(b.level) - severity(a.level) ||
						a.id.localeCompare(b.id),
				),
			readme: {
				html,
				truncated: inspection.readmeSource.length > README_MAX,
			},
		}
		pluginDetails.set(pkg.id, detail)
	}

	// Preserve live reviewed entries for any active package that fell back to its live snapshot.
	if (fallbackPackages.size > 0 && live.safetyList) {
		for (const item of live.safetyList.reviewed) {
			if (fallbackPackages.has(item.package)) {
				reviewedReleases.push(item)
			}
		}
	}

	reviewedReleases.sort(
		(a, b) => a.package.localeCompare(b.package) || a.version.localeCompare(b.version),
	)

	const entries: MarketEntry[] = [...pluginDetails.values()]
		.map(
			({
				id,
				package: pkgName,
				title,
				description,
				category,
				version,
				engine,
				publishedAt,
				repositoryUrl,
				reviewed,
				deprecated,
				advisory,
			}): MarketEntry => ({
				id,
				package: pkgName,
				title,
				description,
				category,
				version,
				engine,
				publishedAt,
				repositoryUrl,
				reviewed,
				deprecated,
				advisory,
			}),
		)
		.toSorted(
			(a, b) =>
				(b.publishedAt ?? '').localeCompare(a.publishedAt ?? '', 'en') ||
				a.id.localeCompare(b.id, 'en'),
		)

	// Keep `generatedAt` stable when `items` did not change so CDN ETag caching remains effective.
	const itemsHash = sha256(entries)
	const liveItemsHash = live.index ? sha256(live.index.items) : null
	const generatedAt =
		live.index !== null && liveItemsHash === itemsHash
			? live.index.generatedAt
			: new Date(now()).toISOString()

	const indexPayload: MarketIndex = {
		format: 1,
		generatedAt,
		items: entries,
	}

	await mkdir(resolve(options.outDir, 'plugins'), { recursive: true })
	await writeFile(resolve(options.outDir, 'index.json'), `${JSON.stringify(indexPayload, null, '\t')}\n`)
	for (const [id, detail] of pluginDetails) {
		await writeFile(
			resolve(options.outDir, 'plugins', `${id}.json`),
			`${JSON.stringify(detail, null, '\t')}\n`,
		)
	}
	await writeFile(resolve(options.outDir, '_headers'), HEADERS_FILE)
	await writeFile(
		resolve(options.outDir, 'index.html'),
		buildIndexHtml(entries.length, generatedAt),
	)

	let safetyListResigned = false
	let safetyListSequence: number | null = live.safetyList?.sequence ?? null

	if (options.signingKey) {
		const { signingKey } = options
		const nextHash = sha256([signingKey.kid, signingKey.x, publishedAdvisories, reviewedReleases])
		const liveHash =
			live.safetyList && live.safetyList.kid === signingKey.kid
				? sha256([signingKey.kid, signingKey.x, live.safetyList.advisories, live.safetyList.reviewed])
				: null
		const liveAgeMs = live.safetyList ? now() - Date.parse(live.safetyList.issuedAt) : Number.POSITIVE_INFINITY

		let jws: string
		if (live.safetyList && liveHash === nextHash && liveAgeMs >= 0 && liveAgeMs < DAY_MS) {
			jws = live.safetyList.jws
			safetyListSequence = live.safetyList.sequence
		} else {
			const sequence = Math.max((live.safetyList?.sequence ?? 0) + 1, Math.floor(now() / 1000))
			const issuedAt = new Date(now()).toISOString()
			const expiresAt = new Date(now() + LIST_LIFETIME_MS).toISOString()
			jws = await signSafetyList(
				{
					sequence,
					issuedAt,
					expiresAt,
					advisories: publishedAdvisories,
					reviewed: reviewedReleases,
				},
				signingKey,
			)
			safetyListResigned = true
			safetyListSequence = sequence
		}
		await writeFile(resolve(options.outDir, 'safety-list.jws'), `${jws}\n`)
	} else if (!options.allowUnsigned) {
		throw new Error('SAFETY_LIST_SIGNING_KEY is required (pass --allow-unsigned for local dry runs)')
	}

	if (options.cacheFile) {
		await saveInspectionCache(options.cacheFile, cache)
	}

	return {
		generatedAt,
		pluginCount: entries.length,
		advisoryCount: publishedAdvisories.length,
		reviewedCount: reviewedReleases.length,
		safetyListResigned,
		safetyListSequence,
		heldReviews,
		newAdvisories,
		warnings,
	}
}

export interface PrVersionCheck {
	readonly version: string
	readonly ok: boolean
	readonly errors: readonly string[]
	readonly warnings: readonly string[]
	readonly findings: readonly Finding[]
	readonly inspection: CachedInspection | null
	readonly vulnerabilities: readonly Vulnerability[]
}

export interface PrPackageCheck {
	readonly id: string
	readonly package: string
	readonly ok: boolean
	readonly errors: readonly string[]
	readonly versions: readonly PrVersionCheck[]
}

export interface PrCheckResult {
	readonly ok: boolean
	readonly repoErrors: readonly string[]
	readonly packages: readonly PrPackageCheck[]
}

export interface CheckPrOptions {
	readonly repoDir: string
	readonly packageIds?: readonly string[]
	readonly registry: NpmRegistryClient
	readonly verify: SigstoreVerify
	readonly fetch: FetchLike
}

/**
 * Verifies repository schemas and performs full provenance, integrity, capability diff, SQL, and
 * OSV checks for the targeted packages (or all active packages if `packageIds` is omitted).
 */
export async function checkPullRequest(options: CheckPrOptions): Promise<PrCheckResult> {
	let repo: RepoState
	try {
		repo = await loadRepoState(options.repoDir)
	} catch (error) {
		return {
			ok: false,
			repoErrors: [error instanceof Error ? error.message : String(error)],
			packages: [],
		}
	}

	const filter = options.packageIds ? new Set(options.packageIds) : null
	const targets = repo.packages.filter((pkg) => (filter ? filter.has(pkg.id) : true))
	const results: PrPackageCheck[] = []

	for (const pkg of targets) {
		const pkgErrors: string[] = []
		const versionChecks: PrVersionCheck[] = []

		const sortedApproved = [...pkg.approved].toSorted((a, b) => semver.compare(a.version, b.version))
		if (pkg.status === 'active' && sortedApproved.length === 0) {
			pkgErrors.push('Active package has no approved versions yet.')
		}

		let previous: CachedInspection | undefined
		for (const approved of sortedApproved) {
			const errors: string[] = []
			const warnings: string[] = []
			let inspection: CachedInspection | null = null
			let vulns: Vulnerability[] = []
			let findings: Finding[] = []

			try {
				inspection = await inspectVersion(
					options.registry,
					options.verify,
					pkg.package,
					approved.version,
				)
				vulns = await findVulnerabilities(options.fetch, pkg.package, approved.version)
			} catch (error) {
				errors.push(
					`Failed to inspect ${pkg.package}@${approved.version}: ${error instanceof Error ? error.message : String(error)}`,
				)
				versionChecks.push({
					version: approved.version,
					ok: false,
					errors,
					warnings,
					findings,
					inspection,
					vulnerabilities: vulns,
				})
				continue
			}

			if (inspection.refusal !== null) {
				errors.push(
					`Refused: ${inspection.refusal.code}${inspection.refusal.detail ? ` (${inspection.refusal.detail})` : ''}`,
				)
			} else {
				if (inspection.pluginId !== pkg.id) {
					errors.push(
						`Plugin ID mismatch: manifest declares "${pkg.id}", package declares "${inspection.pluginId}"`,
					)
				}
				if (inspection.integrity.trim() !== approved.integrity.trim()) {
					errors.push(
						`Integrity mismatch: manifest has "${approved.integrity}", npm has "${inspection.integrity}"`,
					)
				}
				if (inspection.repositoryId !== pkg.repositoryId) {
					errors.push(
						`Repository ID mismatch: manifest has "${pkg.repositoryId}", provenance has "${inspection.repositoryId}"`,
					)
				}
				if (inspection.ownerId !== pkg.ownerId) {
					errors.push(
						`Owner ID mismatch: manifest has "${pkg.ownerId}", provenance has "${inspection.ownerId}"`,
					)
				}
				findings = reasonsToHold(inspection, pkg, previous)
				if (inspection.destructiveSql) {
					warnings.push('Contains destructive SQL migration statements — review migrations carefully.')
				}
				for (const vuln of vulns) {
					if (vuln.malicious) {
						errors.push(`OSV malware advisory: ${vuln.id} (${vuln.summary || 'malicious'})`)
					} else if (!approved.acceptedVulns.includes(vuln.id)) {
						errors.push(
							`Unaccepted OSV vulnerability: ${vuln.id}${vuln.summary ? ` — ${vuln.summary}` : ''}`,
						)
					} else {
						warnings.push(`Accepted OSV vulnerability: ${vuln.id}`)
					}
				}
				previous = inspection
			}

			versionChecks.push({
				version: approved.version,
				ok: errors.length === 0,
				errors,
				warnings,
				findings,
				inspection,
				vulnerabilities: vulns,
			})
		}

		const ok = pkgErrors.length === 0 && versionChecks.every((v) => v.ok)
		results.push({ id: pkg.id, package: pkg.package, ok, errors: pkgErrors, versions: versionChecks })
	}

	return {
		ok: results.every((r) => r.ok),
		repoErrors: [],
		packages: results,
	}
}

function formatCapabilities(cap: CachedInspection['capabilities']): string {
	const parts: string[] = []
	if (cap.database) parts.push('`database`')
	if (cap.secrets) parts.push('`secrets`')
	if (cap.storage) parts.push('`storage`')
	if (cap.network?.length) parts.push(`network: ${cap.network.map((h) => `\`${h}\``).join(', ')}`)
	if (cap.slots?.length) parts.push(`slots: ${cap.slots.map((s) => `\`${s}\``).join(', ')}`)
	if (cap.pages?.length) parts.push(`pages: ${cap.pages.map((p) => `\`${p}\``).join(', ')}`)
	if (cap.permissions?.length) {
		parts.push(`permissions: ${cap.permissions.map((p) => `\`${p}\``).join(', ')}`)
	}
	if (cap.hooks?.length) parts.push(`hooks: ${cap.hooks.map((h) => `\`${h}\``).join(', ')}`)
	return parts.length > 0 ? parts.join('<br>') : 'None'
}

/** Formats a Markdown review summary suitable for both PR comments and GitHub Job Summary. */
export function renderPrReport(result: PrCheckResult): string {
	const lines: string[] = [
		'<!-- pluxum-registry-pr-report -->',
		`## Pluxum Registry Review: ${result.ok ? '✅ Passed' : '❌ Failed'}`,
		'',
	]

	if (result.repoErrors.length > 0) {
		lines.push('### Repository validation errors')
		for (const err of result.repoErrors) lines.push(`- ❌ ${err}`)
		lines.push('')
	}

	if (result.packages.length === 0 && result.repoErrors.length === 0) {
		lines.push('No package manifests changed. Schema validation passed.')
		lines.push('')
		return lines.join('\n')
	}

	for (const pkg of result.packages) {
		lines.push(`### \`${pkg.id}\` (\`${pkg.package}\`) — ${pkg.ok ? '✅ OK' : '❌ Failed'}`)
		for (const err of pkg.errors) lines.push(`- ❌ ${err}`)
		for (const ver of pkg.versions) {
			lines.push('')
			lines.push(`#### v${ver.version} ${ver.ok ? '✅' : '❌'}`)
			if (ver.inspection) {
				lines.push('| Field | Value |')
				lines.push('| --- | --- |')
				lines.push(`| Integrity | \`${ver.inspection.integrity}\` |`)
				lines.push(
					`| Provenance Repo | ${ver.inspection.repositoryUrl ?? '—'} (repo \`${ver.inspection.repositoryId ?? '—'}\`, owner \`${ver.inspection.ownerId ?? '—'}\`) |`,
				)
				lines.push(`| Publisher | ${ver.inspection.publisher ?? '—'} |`)
				lines.push(`| Engine | \`${ver.inspection.engine ?? '—'}\` |`)
				lines.push(`| Browser Code | ${ver.inspection.hasBrowserCode ? 'Yes' : 'No'} |`)
				lines.push(`| Destructive SQL | ${ver.inspection.destructiveSql ? '⚠️ Yes' : 'No'} |`)
				lines.push(`| Size | ${ver.inspection.totalBytes} bytes |`)
				lines.push(`| Capabilities | ${formatCapabilities(ver.inspection.capabilities)} |`)
			}
			if (ver.findings.length > 0) {
				lines.push('')
				lines.push(
					`**Review highlights:** ${ver.findings.map((f) => `\`${f.code}${f.detail ? `: ${f.detail}` : ''}\``).join(', ')}`,
				)
			}
			for (const warn of ver.warnings) lines.push(`- ⚠️ ${warn}`)
			for (const err of ver.errors) lines.push(`- ❌ ${err}`)
		}
		lines.push('')
	}

	return lines.join('\n')
}
