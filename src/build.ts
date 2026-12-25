import { mkdir, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, resolve } from 'node:path'
import { createNpmRegistryClient, createSigstoreVerify, type SafetyListKey } from '@pluxum/runtime'
import { z } from 'zod'
import { buildRegistry } from './registry-core.ts'

const SigningKeySchema = z.object({
	kid: z.string().min(1),
	x: z.string().min(1),
	d: z.string().min(1),
})

function parseArgs(argv: readonly string[]) {
	let outDir = 'dist'
	let cacheFile: string | undefined = '.cache/inspections.json'
	let liveUrl: string | undefined = process.env.PLUXUM_REGISTRY_LIVE_URL?.trim() || undefined
	let metaOut: string | undefined
	let allowUnsigned = false

	for (let i = 0; i < argv.length; i++) {
		const arg = argv[i]
		if (arg === '--out') outDir = argv[++i] ?? outDir
		else if (arg === '--cache') cacheFile = argv[++i]
		else if (arg === '--no-cache') cacheFile = undefined
		else if (arg === '--live-url') liveUrl = argv[++i]
		else if (arg === '--meta-out') metaOut = argv[++i]
		else if (arg === '--allow-unsigned') allowUnsigned = true
	}
	return { outDir, cacheFile, liveUrl, metaOut, allowUnsigned }
}

function readSigningKey(): SafetyListKey | undefined {
	const raw = process.env.SAFETY_LIST_SIGNING_KEY?.trim()
	if (!raw) return undefined
	return SigningKeySchema.parse(JSON.parse(raw))
}

async function main() {
	const args = parseArgs(process.argv.slice(2))
	const repoDir = process.cwd()
	const registryUrl = process.env.PLUXUM_NPM_REGISTRY?.trim() || 'https://registry.npmjs.org/'
	const registry = createNpmRegistryClient({ registry: registryUrl })
	const verify = createSigstoreVerify({
		tufCachePath: resolve(tmpdir(), 'pluxum-registry-sigstore-tuf'),
	})

	const meta = await buildRegistry({
		repoDir,
		outDir: resolve(repoDir, args.outDir),
		cacheFile: args.cacheFile ? resolve(repoDir, args.cacheFile) : undefined,
		liveUrl: args.liveUrl,
		registryUrl,
		signingKey: readSigningKey(),
		allowUnsigned: args.allowUnsigned,
		registry,
		verify,
		fetch: globalThis.fetch,
	})

	if (args.metaOut) {
		const target = resolve(repoDir, args.metaOut)
		await mkdir(dirname(target), { recursive: true })
		await writeFile(target, `${JSON.stringify(meta, null, '\t')}\n`)
	}

	console.log(
		`Built registry: ${meta.pluginCount} plugins, ${meta.advisoryCount} advisories, ${meta.reviewedCount} reviewed releases (safety list sequence: ${meta.safetyListSequence ?? 'unsigned'})`,
	)
	for (const warning of meta.warnings) console.warn(`WARN: ${warning}`)
}

await main()
