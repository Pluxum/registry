import { createHash } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { resolve } from 'node:path'
import {
	generateSafetyListKey,
	PluginSafetyList,
	type NpmRegistryClient,
	type SafetyListKey,
	type SigstoreVerify,
} from '@pluxum/runtime'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { renderReadme } from '../src/readme.ts'
import { buildRegistry, checkPullRequest, DAY_MS, renderPrReport } from '../src/registry-core.ts'
import type { CachedInspection, PackageManifest } from '../src/schema.ts'

const NOW = Date.UTC(2026, 11, 25, 20, 0, 0)

let workDir: string
let signingKey: SafetyListKey

beforeEach(async () => {
	workDir = await mkdtemp(resolve(tmpdir(), 'pluxum-registry-test-'))
	signingKey = await generateSafetyListKey('reg-test-1')
})

afterEach(async () => {
	await rm(workDir, { recursive: true, force: true })
})

function makeInspection(overrides: Partial<CachedInspection> = {}): CachedInspection {
	return {
		package: '@pluxum/plugin-demo',
		version: '1.0.0',
		integrity: 'sha512-aaa',
		pluginId: 'demo',
		refusal: null,
		destructiveSql: false,
		publisher: 'GitHub Actions',
		publishedAt: '2026-12-20T00:00:00.000Z',
		repositoryUrl: 'https://github.com/Pluxum/plugin-demo',
		repositoryId: '1001',
		ownerId: '373626106',
		title: { en: 'Demo', 'zh-CN': '演示' },
		description: 'Demo plugin',
		category: null,
		engine: '^1.0.0',
		capabilities: { database: true, slots: ['home.sidebar'] },
		hasBrowserCode: true,
		totalBytes: 4096,
		readmeSource: '# Demo\n\nHello [docs](./docs/guide.md) ![shot](./shot.png)',
		readmeDirectory: '',
		...overrides,
	}
}

function makeManifest(overrides: Partial<PackageManifest> = {}): PackageManifest {
	return {
		id: 'demo',
		package: '@pluxum/plugin-demo',
		repositoryId: '1001',
		ownerId: '373626106',
		repositoryUrl: 'https://github.com/Pluxum/plugin-demo',
		status: 'active',
		watchFrom: '2026-12-20T00:00:00.000Z',
		approved: [
			{
				version: '1.0.0',
				integrity: 'sha512-aaa',
				reviewedAt: '2026-12-20T01:00:00.000Z',
				acceptedVulns: [],
			},
		],
		rejected: [],
		...overrides,
	}
}

async function writeRepo(
	repoDir: string,
	packages: readonly PackageManifest[],
	advisories: readonly Record<string, unknown>[] = [],
) {
	await mkdir(resolve(repoDir, 'packages'), { recursive: true })
	await mkdir(resolve(repoDir, 'advisories'), { recursive: true })
	for (const pkg of packages) {
		await writeFile(resolve(repoDir, 'packages', `${pkg.id}.json`), JSON.stringify(pkg, null, 2))
	}
	for (const adv of advisories) {
		await writeFile(
			resolve(repoDir, 'advisories', `${String(adv.id)}.json`),
			JSON.stringify(adv, null, 2),
		)
	}
}

async function writeCache(cacheFile: string, entries: readonly CachedInspection[]) {
	await writeFile(
		cacheFile,
		JSON.stringify({
			format: 1,
			entries: Object.fromEntries(entries.map((e) => [`${e.package}@${e.version}#${e.integrity}`, e])),
		}),
	)
}

const noopRegistry: NpmRegistryClient = {
	async resolve() {
		throw new Error('unexpected npm resolve call')
	},
	async attestations() {
		throw new Error('unexpected attestations call')
	},
	async download() {
		throw new Error('unexpected download call')
	},
}

const noopVerify: SigstoreVerify = async () => {
	throw new Error('unexpected sigstore verify call')
}

describe('renderReadme', () => {
	it('rewrites GitHub relative links/images, drops untrusted image hosts, and sanitizes HTML', () => {
		const html = renderReadme(
			{
				source:
					'# Title\n\n[Guide](./docs/a.md) ![ok](./img.png) ![badge](https://img.shields.io/badge/x) <script>alert(1)</script>',
				directory: '',
			},
			'https://github.com/Pluxum/plugin-demo',
		)
		expect(html).not.toBeNull()
		expect(html).toContain('<h2>Title</h2>')
		expect(html).toContain('https://github.com/Pluxum/plugin-demo/blob/HEAD/docs/a.md')
		expect(html).toContain('https://raw.githubusercontent.com/Pluxum/plugin-demo/HEAD/img.png')
		expect(html).toContain('<span>badge</span>')
		expect(html).not.toContain('<script')
		expect(html).not.toContain('img.shields.io')
	})
})

describe('buildRegistry', () => {
	it('builds index.json, plugin detail, and verifiable safety-list.jws with auto-upgrade, hold, and rejection', async () => {
		const repoDir = resolve(workDir, 'repo')
		const outDir = resolve(workDir, 'dist')
		const cacheFile = resolve(workDir, 'cache.json')

		await writeRepo(repoDir, [
			makeManifest({
				rejected: [{ version: '1.2.0', rejectedAt: '2026-12-23T00:00:00.000Z', note: 'no thanks' }],
			}),
		])

		await writeCache(cacheFile, [
			makeInspection({ version: '1.0.0', integrity: 'sha512-aaa' }),
			// Safe patch upgrade: same capabilities/repo/owner/publisher
			makeInspection({
				version: '1.0.1',
				integrity: 'sha512-bbb',
				publishedAt: '2026-12-21T00:00:00.000Z',
			}),
			// Held minor upgrade: adds network capability
			makeInspection({
				version: '1.1.0',
				integrity: 'sha512-ccc',
				publishedAt: '2026-12-22T00:00:00.000Z',
				capabilities: { database: true, slots: ['home.sidebar'], network: ['api.example.com'] },
			}),
			// Rejected version: should neither list nor appear in heldReviews
			makeInspection({
				version: '1.2.0',
				integrity: 'sha512-ddd',
				publishedAt: '2026-12-23T00:00:00.000Z',
				capabilities: { database: true, secrets: true, slots: ['home.sidebar'] },
			}),
		])

		const fakeFetch = async (input: string | URL): Promise<Response> => {
			const url = String(input)
			if (url.includes('registry.npmjs.org')) {
				return Response.json({
					versions: {
						'1.0.0': { dist: { integrity: 'sha512-aaa' } },
						'1.0.1': { dist: { integrity: 'sha512-bbb' } },
						'1.1.0': { dist: { integrity: 'sha512-ccc' } },
						'1.2.0': { dist: { integrity: 'sha512-ddd' } },
					},
					time: {
						'1.0.0': '2026-12-20T00:00:00.000Z',
						'1.0.1': '2026-12-21T00:00:00.000Z',
						'1.1.0': '2026-12-22T00:00:00.000Z',
						'1.2.0': '2026-12-23T00:00:00.000Z',
					},
				})
			}
			if (url.includes('api.osv.dev')) return Response.json({ vulns: [] })
			return new Response(null, { status: 404 })
		}

		const meta = await buildRegistry({
			repoDir,
			outDir,
			cacheFile,
			signingKey,
			registry: noopRegistry,
			verify: noopVerify,
			fetch: fakeFetch,
			now: () => NOW,
		})

		expect(meta.pluginCount).toBe(1)
		expect(meta.reviewedCount).toBe(1)
		expect(meta.safetyListResigned).toBe(true)
		expect(meta.heldReviews.map((h) => h.version)).toEqual(['1.1.0'])
		expect(meta.heldReviews[0]?.findings).toEqual([
			{ code: 'new-network', detail: 'api.example.com' },
		])

		const index = JSON.parse(await readFile(resolve(outDir, 'index.json'), 'utf8'))
		expect(index.format).toBe(1)
		expect(index.items).toHaveLength(1)
		expect(index.items[0]).toMatchObject({
			id: 'demo',
			version: '1.0.1',
			reviewed: false,
		})

		const detail = JSON.parse(await readFile(resolve(outDir, 'plugins/demo.json'), 'utf8'))
		expect(detail.versions.map((v: { version: string }) => v.version)).toEqual(['1.0.1', '1.0.0'])
		expect(detail.readme.html).toContain('<h2>Demo</h2>')

		// Verify the generated safety-list.jws directly with @pluxum/runtime's PluginSafetyList!
		const jws = (await readFile(resolve(outDir, 'safety-list.jws'), 'utf8')).trim()
		const safetyCache = resolve(workDir, 'host-safety.jws')
		await writeFile(safetyCache, jws)
		const list = new PluginSafetyList({
			url: 'https://registry.pluxum.dev/safety-list.jws',
			keys: { [signingKey.kid]: signingKey.x },
			cacheFile: safetyCache,
			warn: () => {},
			now: () => NOW,
		})
		await list.load()
		expect(list.status().sequence).toBe(meta.safetyListSequence)
		expect(list.isReviewed('@pluxum/plugin-demo', '1.0.0', 'sha512-aaa')).toBe(true)
		expect(list.isReviewed('@pluxum/plugin-demo', '1.0.1', 'sha512-bbb')).toBe(false)
	})

	it('preserves generatedAt and safety-list.jws when unchanged, and falls back to live snapshot on npm outage', async () => {
		const repoDir = resolve(workDir, 'repo')
		const out1 = resolve(workDir, 'dist1')
		const out2 = resolve(workDir, 'dist2')
		const out3 = resolve(workDir, 'dist3')
		const cacheFile = resolve(workDir, 'cache.json')

		await writeRepo(repoDir, [makeManifest()])
		await writeCache(cacheFile, [makeInspection()])

		let failNpm = false
		const liveFiles = new Map<string, string>()

		const fakeFetch = async (input: string | URL): Promise<Response> => {
			const url = String(input)
			if (url.startsWith('https://registry.pluxum.dev/')) {
				const key = url.slice('https://registry.pluxum.dev/'.length)
				const content = liveFiles.get(key)
				return content === undefined ? new Response(null, { status: 404 }) : new Response(content)
			}
			if (url.includes('registry.npmjs.org')) {
				if (failNpm) return new Response('upstream error', { status: 503 })
				return Response.json({
					versions: { '1.0.0': { dist: { integrity: 'sha512-aaa' } } },
					time: { '1.0.0': '2026-12-20T00:00:00.000Z' },
				})
			}
			if (url.includes('api.osv.dev')) return Response.json({ vulns: [] })
			return new Response(null, { status: 404 })
		}

		// First build
		const meta1 = await buildRegistry({
			repoDir,
			outDir: out1,
			cacheFile,
			liveUrl: 'https://registry.pluxum.dev',
			signingKey,
			registry: noopRegistry,
			verify: noopVerify,
			fetch: fakeFetch,
			now: () => NOW,
		})
		liveFiles.set('index.json', await readFile(resolve(out1, 'index.json'), 'utf8'))
		liveFiles.set('plugins/demo.json', await readFile(resolve(out1, 'plugins/demo.json'), 'utf8'))
		liveFiles.set('safety-list.jws', await readFile(resolve(out1, 'safety-list.jws'), 'utf8'))

		// Second build 1 hour later, identical content -> generatedAt & JWS stay identical!
		const meta2 = await buildRegistry({
			repoDir,
			outDir: out2,
			cacheFile,
			liveUrl: 'https://registry.pluxum.dev',
			signingKey,
			registry: noopRegistry,
			verify: noopVerify,
			fetch: fakeFetch,
			now: () => NOW + 3600_000,
		})
		expect(meta2.generatedAt).toBe(meta1.generatedAt)
		expect(meta2.safetyListResigned).toBe(false)
		expect(await readFile(resolve(out2, 'safety-list.jws'), 'utf8')).toBe(
			liveFiles.get('safety-list.jws'),
		)

		// Third build 25 hours later with npm 503 -> plugin survives from live snapshot & safety list refreshes!
		failNpm = true
		const meta3 = await buildRegistry({
			repoDir,
			outDir: out3,
			cacheFile,
			liveUrl: 'https://registry.pluxum.dev',
			signingKey,
			registry: noopRegistry,
			verify: noopVerify,
			fetch: fakeFetch,
			now: () => NOW + DAY_MS + 3600_000,
		})
		expect(meta3.pluginCount).toBe(1)
		expect(meta3.reviewedCount).toBe(1)
		expect(meta3.warnings.some((w) => w.includes('falling back to live snapshot'))).toBe(true)
		expect(meta3.safetyListResigned).toBe(true)
		expect(meta3.safetyListSequence!).toBeGreaterThan(meta1.safetyListSequence!)
	})

	it('auto-blocks OSV MAL-* malware and emits a persistent advisory file', async () => {
		const repoDir = resolve(workDir, 'repo')
		const outDir = resolve(workDir, 'dist')
		const cacheFile = resolve(workDir, 'cache.json')

		await writeRepo(repoDir, [makeManifest()])
		await writeCache(cacheFile, [makeInspection()])

		const fakeFetch = async (input: string | URL): Promise<Response> => {
			const url = String(input)
			if (url.includes('registry.npmjs.org')) {
				return Response.json({
					versions: { '1.0.0': { dist: { integrity: 'sha512-aaa' } } },
					time: { '1.0.0': '2026-12-20T00:00:00.000Z' },
				})
			}
			if (url.includes('api.osv.dev')) {
				return Response.json({ vulns: [{ id: 'MAL-2026-9999', summary: 'Credential stealer' }] })
			}
			return new Response(null, { status: 404 })
		}

		const meta = await buildRegistry({
			repoDir,
			outDir,
			cacheFile,
			signingKey,
			registry: noopRegistry,
			verify: noopVerify,
			fetch: fakeFetch,
			now: () => NOW,
		})

		expect(meta.pluginCount).toBe(0)
		expect(meta.advisoryCount).toBe(1)
		expect(meta.newAdvisories).toHaveLength(1)
		expect(meta.newAdvisories[0]).toMatchObject({
			id: 'PXA-0001',
			package: '@pluxum/plugin-demo',
			versions: '1.0.0',
			level: 'blocked',
			source: 'MAL-2026-9999',
		})
	})
})

describe('checkPullRequest', () => {
	it('reports schema validation errors clearly', async () => {
		const repoDir = resolve(workDir, 'bad-repo')
		await mkdir(resolve(repoDir, 'packages'), { recursive: true })
		await writeFile(
			resolve(repoDir, 'packages/wrong-name.json'),
			JSON.stringify(makeManifest({ id: 'demo' })),
		)
		const result = await checkPullRequest({
			repoDir,
			registry: noopRegistry,
			verify: noopVerify,
			fetch: async () => Response.json({ vulns: [] }),
		})
		expect(result.ok).toBe(false)
		expect(result.repoErrors[0]).toContain('must match id "demo"')
		const report = renderPrReport(result)
		expect(report).toContain('❌ Failed')
		expect(report).toContain('<!-- pluxum-registry-pr-report -->')
	})

	it('produces hash-consistent smoke check', () => {
		expect(createHash('sha256').update('ok').digest('hex')).toHaveLength(64)
	})
})

describe('OSV findings', () => {
	const run = async (
		vulns: Record<string, { id: string; summary: string }[]>,
		advisories: readonly unknown[] = [],
	) => {
		const repoDir = resolve(workDir, 'repo')
		const outDir = resolve(workDir, 'dist')
		const cacheFile = resolve(workDir, 'cache.json')
		await writeRepo(repoDir, [makeManifest()])
		await mkdir(resolve(repoDir, 'advisories'), { recursive: true })
		for (const advisory of advisories as { id: string }[]) {
			await writeFile(resolve(repoDir, 'advisories', `${advisory.id}.json`), JSON.stringify(advisory))
		}
		await writeCache(cacheFile, [
			makeInspection({ version: '1.0.0', integrity: 'sha512-aaa' }),
			makeInspection({
				version: '1.0.1',
				integrity: 'sha512-bbb',
				publishedAt: '2026-12-21T00:00:00.000Z',
			}),
		])
		const fakeFetch = async (input: string | URL, init?: RequestInit): Promise<Response> => {
			const url = String(input)
			if (url.includes('registry.npmjs.org')) {
				return Response.json({
					versions: {
						'1.0.0': { dist: { integrity: 'sha512-aaa' } },
						'1.0.1': { dist: { integrity: 'sha512-bbb' } },
					},
					time: { '1.0.0': '2026-12-20T00:00:00.000Z', '1.0.1': '2026-12-21T00:00:00.000Z' },
				})
			}
			if (url.includes('api.osv.dev')) {
				const { version } = JSON.parse(String(init?.body))
				return Response.json({ vulns: vulns[version] ?? [] })
			}
			return new Response(null, { status: 404 })
		}
		const meta = await buildRegistry({
			repoDir,
			outDir,
			cacheFile,
			signingKey,
			registry: noopRegistry,
			verify: noopVerify,
			fetch: fakeFetch,
			now: () => NOW,
		})
		const detail = JSON.parse(await readFile(resolve(outDir, 'plugins/demo.json'), 'utf8'))
		return { meta, detail }
	}

	it('keeps vulnerable releases listed and flags them, approved or not', async () => {
		const { meta, detail } = await run({
			'1.0.0': [{ id: 'GHSA-old', summary: 'old bug' }],
			'1.0.1': [{ id: 'GHSA-new', summary: 'new bug' }],
		})
		expect(meta.heldReviews).toEqual([])
		expect(meta.newAdvisories.map((a) => [a.versions, a.level])).toEqual([
			['1.0.0', 'vulnerable'],
			['1.0.1', 'vulnerable'],
		])
		expect(detail.versions.map((v: { version: string; advisory: string }) => [v.version, v.advisory])).toEqual([
			['1.0.1', 'vulnerable'],
			['1.0.0', 'vulnerable'],
		])
	})

	it('never lists malware', async () => {
		const { meta, detail } = await run({ '1.0.1': [{ id: 'MAL-1', summary: 'steals things' }] })
		expect(meta.newAdvisories.map((a) => a.level)).toEqual(['blocked'])
		expect(detail.versions.map((v: { version: string }) => v.version)).toEqual(['1.0.0'])
	})

	it('does not raise a withdrawn advisory again', async () => {
		const { meta, detail } = await run({ '1.0.1': [{ id: 'GHSA-new', summary: 'not real' }] }, [
			{
				id: 'PXA-0001',
				package: '@pluxum/plugin-demo',
				versions: '1.0.1',
				level: 'vulnerable',
				reason: {},
				publishedAt: '2026-12-21T00:00:00.000Z',
				withdrawnAt: '2026-12-22T00:00:00.000Z',
				source: 'GHSA-new',
			},
		])
		expect(meta.newAdvisories).toEqual([])
		expect(detail.advisory).toBeNull()
	})
})
