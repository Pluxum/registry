import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { resolve } from 'node:path'
import {
	buildPluginInstallReview,
	DEFAULT_PLUGIN_ARCHIVE_LIMITS,
	PluginInstallError,
	unpackPluginArchive,
	verifyIntegrityDigest,
	verifyNpmProvenance,
	type NpmRegistryClient,
	type SigstoreVerify,
} from '@pluxum/runtime'
import semver from 'semver'
import { NO_README, readReadme } from './readme.ts'
import type { CachedInspection, Capabilities, Finding } from './schema.ts'

/** Error codes that indicate an upstream outage rather than a broken package. */
export const TRANSIENT_INSTALL_ERRORS: ReadonlySet<string> = new Set([
	'REGISTRY_UNAVAILABLE',
	'PROVENANCE_UNAVAILABLE',
])

export function isTransientError(error: unknown): boolean {
	return error instanceof PluginInstallError && TRANSIENT_INSTALL_ERRORS.has(error.code)
}

async function readPackageJson(dir: string) {
	const parsed: unknown = JSON.parse(await readFile(resolve(dir, 'package.json'), 'utf8'))
	const field = (name: string): unknown =>
		typeof parsed === 'object' && parsed !== null ? Reflect.get(parsed, name) : undefined
	const description = field('description')
	return {
		description: typeof description === 'string' ? description.slice(0, 500) : '',
		repository: field('repository'),
	}
}

/**
 * Downloads one npm package version, verifies its Sigstore provenance and integrity without
 * executing any plugin code, and extracts static capabilities, SQL risk, and README.
 *
 * Rejects on transient npm/Sigstore outages; returns a record with `refusal !== null` for
 * invalid or unattested packages.
 */
export async function inspectVersion(
	registry: NpmRegistryClient,
	verify: SigstoreVerify,
	name: string,
	wanted?: string,
): Promise<CachedInspection> {
	const release = await registry.resolve(name, wanted)
	const { version, integrity } = release
	const base: CachedInspection = {
		package: name,
		version,
		integrity,
		pluginId: null,
		refusal: null,
		destructiveSql: false,
		publisher: release.publisher ?? null,
		publishedAt: release.publishedAt ?? null,
		repositoryUrl: null,
		repositoryId: null,
		ownerId: null,
		title: {},
		description: '',
		category: null,
		engine: null,
		capabilities: {},
		hasBrowserCode: false,
		totalBytes: 0,
		readmeSource: NO_README.source,
		readmeDirectory: NO_README.directory,
	}
	const refuse = (
		refusal: Finding,
		facts: Partial<CachedInspection> = {},
	): CachedInspection => ({
		...base,
		...facts,
		pluginId: null,
		refusal,
		destructiveSql: false,
		readmeSource: NO_README.source,
		readmeDirectory: NO_README.directory,
	})

	if (!release.hasProvenance) return refuse({ code: 'no-provenance' })

	let dir: string | undefined
	try {
		const { repository } = await verifyNpmProvenance(
			release,
			await registry.attestations(release),
			verify,
		)
		if (!repository?.id || !repository.ownerId) return refuse({ code: 'no-provenance' })

		const archive = await registry.download(release, DEFAULT_PLUGIN_ARCHIVE_LIMITS.maxArchiveBytes)
		if (!verifyIntegrityDigest(archive, integrity)) {
			return refuse({ code: 'invalid-package', detail: 'integrity' })
		}

		dir = await mkdtemp(resolve(tmpdir(), 'pluxum-registry-'))
		const root = resolve(dir, 'package')
		await unpackPluginArchive(archive, root)
		const review = await buildPluginInstallReview(root)
		const { description, repository: source } = await readPackageJson(root)

		const facts: Partial<CachedInspection> = {
			repositoryUrl: repository.url,
			repositoryId: repository.id,
			ownerId: repository.ownerId,
			title: { ...review.title },
			description,
			category: review.category ?? null,
			engine: review.engine ?? null,
			capabilities: review.capabilities ?? {},
			hasBrowserCode: review.hasBrowserCode,
			totalBytes: review.totalBytes,
		}
		if (review.name !== name || review.version !== version) {
			return refuse({ code: 'invalid-package', detail: `${review.name}@${review.version}` }, facts)
		}
		if (semver.validRange(review.engine ?? null) === null) {
			return refuse({ code: 'invalid-package', detail: 'pluxum.engine' }, facts)
		}
		if (review.symlinkViolations.length > 0) return refuse({ code: 'has-links' }, facts)

		const readme = await readReadme(root, source)
		return {
			...base,
			...facts,
			pluginId: review.id,
			refusal: null,
			destructiveSql: review.hasDestructiveSql,
			readmeSource: readme.source,
			readmeDirectory: readme.directory,
		}
	} catch (error) {
		if (isTransientError(error)) throw error
		const message = error instanceof Error ? error.message : String(error)
		return refuse({
			code: 'invalid-package',
			detail: (dir ? message.replaceAll(dir, '') : message).slice(0, 500),
		})
	} finally {
		if (dir) await rm(dir, { recursive: true, force: true })
	}
}

const FLAGS = ['database', 'secrets', 'storage'] as const
const LISTS = ['slots', 'pages', 'permissions', 'hooks'] as const

const added = (next: readonly string[] = [], previous: readonly string[] = []) =>
	next.filter((item) => !previous.includes(item))

/** Capabilities granted in `next` that were absent in `previous`. */
export function newAbilities(next: Capabilities, previous: Capabilities): Finding[] {
	return [
		...added(next.network, previous.network).map((detail): Finding => ({
			code: 'new-network',
			detail,
		})),
		...FLAGS.filter((flag) => next[flag] === true && previous[flag] !== true).map(
			(detail): Finding => ({ code: 'new-capability', detail }),
		),
		...LISTS.flatMap((list) =>
			added(next[list], previous[list]).map((item): Finding => ({
				code: 'new-capability',
				detail: `${list}: ${item}`,
			})),
		),
	]
}

/** Reasons a valid version must wait for human PR approval rather than auto-listing. */
export function reasonsToHold(
	inspection: Pick<
		CachedInspection,
		'repositoryId' | 'ownerId' | 'repositoryUrl' | 'publisher' | 'capabilities' | 'hasBrowserCode' | 'destructiveSql'
	>,
	home: Readonly<{ repositoryId: string; ownerId: string }>,
	previous:
		| Pick<CachedInspection, 'publisher' | 'capabilities' | 'hasBrowserCode'>
		| undefined,
): Finding[] {
	const moved = inspection.repositoryId !== home.repositoryId || inspection.ownerId !== home.ownerId
	return [
		...(previous ? [] : [{ code: 'first-release' } as const]),
		...(moved
			? [{ code: 'repository-changed', detail: inspection.repositoryUrl ?? undefined } as const]
			: []),
		...(previous && previous.publisher !== (inspection.publisher ?? null)
			? [{ code: 'publisher-changed', detail: inspection.publisher ?? undefined } as const]
			: []),
		...(previous ? newAbilities(inspection.capabilities, previous.capabilities) : []),
		...(previous && inspection.hasBrowserCode && !previous.hasBrowserCode
			? [{ code: 'new-browser-code' } as const]
			: []),
		...(inspection.destructiveSql ? [{ code: 'destructive-sql' } as const] : []),
	]
}
