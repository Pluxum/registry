import type { PluginAdvisoryLevel } from '@pluxum/runtime'
import semver from 'semver'
import { z } from 'zod'

export const ADVISORY_LEVELS = [
	'abandoned',
	'vulnerable',
	'blocked',
	'malicious',
] as const satisfies readonly PluginAdvisoryLevel[]
export type { PluginAdvisoryLevel }

export const PACKAGE_STATUSES = ['active', 'withdrawn'] as const
export type PackageStatus = (typeof PACKAGE_STATUSES)[number]

export const FINDING_CODES = [
	// Hard refusals: cannot be listed.
	'invalid-package',
	'no-provenance',
	'plugin-id-changed',
	'has-links',
	// Soft holds: require human PR approval.
	'first-release',
	'repository-changed',
	'publisher-changed',
	'new-network',
	'new-capability',
	'new-browser-code',
	'destructive-sql',
	'vulnerability',
] as const
export type FindingCode = (typeof FINDING_CODES)[number]

export const FindingSchema = z.object({
	code: z.enum(FINDING_CODES),
	detail: z.string().optional(),
})
export type Finding = z.infer<typeof FindingSchema>

export const LocalizedTextSchema = z.record(z.string(), z.string())
const HttpsUrl = z.url({ protocol: /^https$/ })
const WebUrl = z.url({ protocol: /^https?$/ })
const SemverVersion = z.string().refine((value) => semver.valid(value) !== null, 'must be valid semver')
const SemverRange = z
	.string()
	.max(1000)
	.refine((value) => semver.validRange(value) !== null, 'must be a valid semver range')
const IsoDateTime = z.iso.datetime({ offset: true })

export const CapabilitiesSchema = z.object({
	database: z.boolean().optional(),
	secrets: z.boolean().optional(),
	storage: z.boolean().optional(),
	network: z.array(z.string()).readonly().optional(),
	slots: z.array(z.string()).readonly().optional(),
	pages: z.array(z.string()).readonly().optional(),
	permissions: z.array(z.string()).readonly().optional(),
	hooks: z.array(z.string()).readonly().optional(),
})
export type Capabilities = z.infer<typeof CapabilitiesSchema>

export const ApprovedReleaseSchema = z.object({
	version: SemverVersion,
	/** Subresource integrity string of the exact reviewed npm tarball (e.g. `sha512-...`). */
	integrity: z.string().min(1),
	reviewedAt: IsoDateTime,
	note: z.string().max(1000).optional(),
	/** Non-malicious OSV ids a maintainer dismissed for this version: no advisory is raised for them. */
	acceptedVulns: z.array(z.string().min(1)).default([]),
})
export type ApprovedRelease = z.infer<typeof ApprovedReleaseSchema>

export const RejectedReleaseSchema = z.object({
	version: SemverVersion,
	rejectedAt: IsoDateTime,
	note: z.string().min(1).max(1000),
})
export type RejectedRelease = z.infer<typeof RejectedReleaseSchema>

/** One file in `packages/<id>.json`. */
export const PackageManifestSchema = z.object({
	id: z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/, 'must be a lowercase plugin id slug'),
	package: z.string().min(1).max(214),
	/** Numeric GitHub repository ID from Sigstore provenance (survives renames). */
	repositoryId: z.string().regex(/^\d+$/, 'must be a numeric GitHub repository ID'),
	/** Numeric GitHub owner ID from Sigstore provenance (detects org/user transfer). */
	ownerId: z.string().regex(/^\d+$/, 'must be a numeric GitHub owner ID'),
	repositoryUrl: HttpsUrl,
	status: z.enum(PACKAGE_STATUSES).default('active'),
	/** Ignore versions published on or before this timestamp when polling for new releases. */
	watchFrom: IsoDateTime,
	approved: z.array(ApprovedReleaseSchema).default([]),
	/** Versions explicitly turned down so the poller does not re-open review PRs for them. */
	rejected: z.array(RejectedReleaseSchema).default([]),
})
export type PackageManifest = z.infer<typeof PackageManifestSchema>

/** One file in `advisories/PXA-<NNNN>.json`. */
export const AdvisoryFileSchema = z.object({
	id: z.string().regex(/^PXA-\d{1,8}$/, 'must be PXA-<digits>'),
	package: z.string().min(1).max(214),
	versions: SemverRange.default('*'),
	level: z.enum(ADVISORY_LEVELS),
	reason: z.record(z.string(), z.string().max(2000)).default({}),
	fixedIn: z.string().max(256).optional(),
	replacement: z.string().max(214).optional(),
	url: HttpsUrl.optional(),
	publishedAt: IsoDateTime,
	/** Present when a recall has been withdrawn; withdrawn recalls are omitted from the active list. */
	withdrawnAt: IsoDateTime.optional(),
	/** Upstream identifier (e.g. OSV `MAL-...`) that triggered an automated recall. */
	source: z.string().max(128).optional(),
})
export type AdvisoryFile = z.infer<typeof AdvisoryFileSchema>

/** Active advisory shape published in both `plugins/<id>.json` and `safety-list.jws`. */
export const PublishedAdvisorySchema = z.object({
	id: z.string(),
	package: z.string(),
	versions: z.string(),
	level: z.enum(ADVISORY_LEVELS),
	reason: LocalizedTextSchema,
	fixedIn: z.string().optional(),
	replacement: z.string().optional(),
	url: WebUrl.optional(),
	publishedAt: z.string(),
})
export type PublishedAdvisory = z.infer<typeof PublishedAdvisorySchema>

export const MarketEntrySchema = z.object({
	id: z.string(),
	package: z.string(),
	title: LocalizedTextSchema,
	description: z.string(),
	category: z.string().nullable(),
	version: SemverVersion,
	engine: z.string().nullable(),
	publishedAt: z.string().nullable(),
	repositoryUrl: WebUrl,
	reviewed: z.boolean(),
	deprecated: z.string().nullable(),
	advisory: z.enum(ADVISORY_LEVELS).nullable(),
})
export type MarketEntry = z.infer<typeof MarketEntrySchema>

export const MarketIndexSchema = z.object({
	format: z.literal(1),
	generatedAt: z.string(),
	items: z.array(MarketEntrySchema),
})
export type MarketIndex = z.infer<typeof MarketIndexSchema>

export const MarketReadmeSchema = z.object({
	html: z.string().nullable(),
	truncated: z.boolean(),
})
export type MarketReadme = z.infer<typeof MarketReadmeSchema>

export const MarketPluginDetailSchema = MarketEntrySchema.extend({
	publisher: z.string().nullable(),
	capabilities: CapabilitiesSchema,
	hasBrowserCode: z.boolean(),
	totalBytes: z.number(),
	versions: z.array(
		z.object({
			version: z.string(),
			publishedAt: z.string().nullable(),
			reviewed: z.boolean(),
			advisory: z.enum(ADVISORY_LEVELS).nullable(),
		}),
	),
	advisories: z.array(
		PublishedAdvisorySchema.extend({
			affectsCurrent: z.boolean(),
		}),
	),
	readme: MarketReadmeSchema,
})
export type MarketPluginDetail = z.infer<typeof MarketPluginDetailSchema>

/** Immutable inspection facts cached across builds by `${package}@${version}#${integrity}`. */
export const CachedInspectionSchema = z.object({
	package: z.string(),
	version: z.string(),
	integrity: z.string(),
	pluginId: z.string().nullable(),
	refusal: FindingSchema.nullable(),
	destructiveSql: z.boolean(),
	publisher: z.string().nullable(),
	publishedAt: z.string().nullable(),
	repositoryUrl: z.string().nullable(),
	repositoryId: z.string().nullable(),
	ownerId: z.string().nullable(),
	title: LocalizedTextSchema,
	description: z.string(),
	category: z.string().nullable(),
	engine: z.string().nullable(),
	capabilities: CapabilitiesSchema,
	hasBrowserCode: z.boolean(),
	totalBytes: z.number(),
	readmeSource: z.string(),
	readmeDirectory: z.string(),
})
export type CachedInspection = z.infer<typeof CachedInspectionSchema>

export const InspectionCacheFileSchema = z.object({
	format: z.literal(1),
	entries: z.record(z.string(), CachedInspectionSchema).default({}),
})
export type InspectionCacheFile = z.infer<typeof InspectionCacheFileSchema>
