import { execFileSync } from 'node:child_process'
import { appendFile, mkdir, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, resolve } from 'node:path'
import { createNpmRegistryClient, createSigstoreVerify } from '@pluxum/runtime'
import { checkPullRequest, renderPrReport } from './registry-core.ts'

function parseArgs(argv: readonly string[]) {
	let base: string | undefined
	let reportFile: string | undefined
	let checkAll = false
	const explicitIds: string[] = []

	for (let i = 0; i < argv.length; i++) {
		const arg = argv[i]
		if (arg === '--base') {
			base = argv[++i]
		} else if (arg === '--report-file') {
			reportFile = argv[++i]
		} else if (arg === '--all') {
			checkAll = true
		} else if (arg === '--package') {
			const id = argv[++i]
			if (id) explicitIds.push(id)
		}
	}
	return { base, reportFile, checkAll, explicitIds }
}

function changedPackageIds(repoDir: string, base: string): string[] {
	const output = execFileSync('git', ['diff', '--name-only', '--diff-filter=ACMR', `${base}...HEAD`], {
		cwd: repoDir,
		encoding: 'utf8',
	})
	const ids: string[] = []
	for (const line of output.split('\n')) {
		const match = /^packages\/([a-z0-9][a-z0-9-]{0,63})\.json$/.exec(line.trim())
		if (match?.[1]) ids.push(match[1])
	}
	return ids
}

async function main() {
	const args = parseArgs(process.argv.slice(2))
	const repoDir = process.cwd()

	let packageIds: string[] | undefined
	if (args.explicitIds.length > 0) {
		packageIds = args.explicitIds
	} else if (!args.checkAll && args.base) {
		packageIds = changedPackageIds(repoDir, args.base)
	}

	const registry = createNpmRegistryClient({
		registry: process.env.PLUXUM_NPM_REGISTRY?.trim() || undefined,
	})
	const verify = createSigstoreVerify({
		tufCachePath: resolve(tmpdir(), 'pluxum-registry-sigstore-tuf'),
	})

	const result = await checkPullRequest({
		repoDir,
		packageIds,
		registry,
		verify,
		fetch: globalThis.fetch,
	})

	const report = renderPrReport(result)
	process.stdout.write(`${report}\n`)

	if (args.reportFile) {
		await mkdir(dirname(args.reportFile), { recursive: true })
		await writeFile(args.reportFile, `${report}\n`)
	}
	if (process.env.GITHUB_STEP_SUMMARY) {
		await appendFile(process.env.GITHUB_STEP_SUMMARY, `${report}\n`)
	}

	if (!result.ok) process.exit(1)
}

await main()
