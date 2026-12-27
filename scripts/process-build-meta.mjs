// Processes `.tmp/build-meta.json` emitted by `src/build.ts` during publish runs:
// 1. Commits any new advisories raised from OSV to `advisories/`. For malware (`blocked`) it also
//    opens an Issue so a maintainer can confirm whether to escalate it to `malicious`.
// 2. Opens or updates review PRs for newly held plugin versions (skipping rejected ones).
import { execFileSync } from 'node:child_process'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'

const metaPath = process.argv[2]
if (!metaPath) {
	console.error('Usage: node scripts/process-build-meta.mjs <build-meta.json>')
	process.exit(1)
}

const meta = JSON.parse(await readFile(metaPath, 'utf8'))
const repoDir = process.cwd()

function git(...args) {
	return execFileSync('git', args, { cwd: repoDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}

function gh(...args) {
	return execFileSync('gh', args, { cwd: repoDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}

// 1. Persist advisories raised from OSV to main, and open tracking Issues for malware.
if (Array.isArray(meta.newAdvisories) && meta.newAdvisories.length > 0) {
	await mkdir(resolve(repoDir, 'advisories'), { recursive: true })
	for (const advisory of meta.newAdvisories) {
		const target = resolve(repoDir, 'advisories', `${advisory.id}.json`)
		await writeFile(target, `${JSON.stringify(advisory, null, '\t')}\n`)
		git('add', target)
	}
	git('config', 'user.name', 'github-actions[bot]')
	git('config', 'user.email', '41898282+github-actions[bot]@users.noreply.github.com')
	const ids = meta.newAdvisories.map((a) => a.id).join(', ')
	git('commit', '-m', `chore(advisories): flag releases listed by OSV (${ids})`)
	git('push', 'origin', 'HEAD:main')

	for (const advisory of meta.newAdvisories.filter((item) => item.level === 'blocked')) {
		const title = `[Malware Review] ${advisory.id}: ${advisory.package}@${advisory.versions}`
		const body = [
			`Automated OSV malware detection created **${advisory.id}** (\`level: "blocked"\`) and updated \`safety-list.jws\`.`,
			'',
			`- **Package:** \`${advisory.package}\``,
			`- **Version:** \`${advisory.versions}\``,
			`- **OSV Source:** ${advisory.url ?? advisory.source ?? 'unknown'}`,
			'',
			'Please confirm whether this release is truly malicious. If confirmed, update `advisories/' +
				`${advisory.id}.json\` to \`"level": "malicious"\` so Pluxum instances automatically disable running copies.`,
		].join('\n')
		gh('issue', 'create', '--title', title, '--body', body)
	}
}

// 2. Open or update review PRs for held versions.
if (Array.isArray(meta.heldReviews) && meta.heldReviews.length > 0) {
	const baseSha = git('rev-parse', 'HEAD')
	git('config', 'user.name', 'github-actions[bot]')
	git('config', 'user.email', '41898282+github-actions[bot]@users.noreply.github.com')

	for (const item of meta.heldReviews) {
		const safeVersion = item.version.replace(/[^a-zA-Z0-9._-]/g, '-')
		const branch = `review/${item.id}-${safeVersion}`
		const manifestPath = resolve(repoDir, 'packages', `${item.id}.json`)
		const manifest = JSON.parse(await readFile(manifestPath, 'utf8'))

		const approved = Array.isArray(manifest.approved) ? [...manifest.approved] : []
		const existingIdx = approved.findIndex((entry) => entry.version === item.version)
		if (existingIdx >= 0) approved[existingIdx] = item.suggestedApproved
		else approved.push(item.suggestedApproved)

		const updated = { ...manifest, approved }
		const nextText = `${JSON.stringify(updated, null, '\t')}\n`

		git('checkout', '-B', branch, baseSha)
		await writeFile(manifestPath, nextText)
		if (git('status', '--porcelain') === '') {
			git('checkout', baseSha)
			continue
		}
		git('add', manifestPath)
		git('commit', '-m', `review(${item.id}): approve ${item.package}@${item.version}`)
		git('push', '--force-with-lease', 'origin', branch)

		const existingPrs = JSON.parse(
			gh('pr', 'list', '--head', branch, '--state', 'open', '--json', 'number'),
		)
		const findingsList = item.findings
			.map((f) => `- \`${f.code}\`${f.detail ? `: ${f.detail}` : ''}`)
			.join('\n')
		const body = [
			`Automated review hold for **\`${item.package}@${item.version}\`** (module \`${item.id}\`).`,
			'',
			'### Why this version was held',
			findingsList,
			'',
			'### Provenance & metadata',
			`- **Integrity:** \`${item.integrity}\``,
			`- **Repository:** ${item.repositoryUrl ?? '—'} (repo \`${item.repositoryId ?? '—'}\`, owner \`${item.ownerId ?? '—'}\`)`,
			`- **Publisher:** ${item.publisher ?? '—'}`,
			`- **Previous listed version:** ${item.previousVersion ? `\`${item.previousVersion}\`` : 'none'}`,
			`- **Destructive SQL:** ${item.destructiveSql ? 'Yes' : 'No'}`,
			'',
			'### Actions',
			'- **Approve:** Merge this PR after reviewing the PR check report.',
			`- **Reject:** Add \`{ "version": "${item.version}", "rejectedAt": "...", "note": "..." }\` to \`rejected\` in \`packages/${item.id}.json\` and close this PR so polling will not re-open it.`,
		].join('\n')

		if (existingPrs.length === 0) {
			gh(
				'pr',
				'create',
				'--head',
				branch,
				'--base',
				'main',
				'--title',
				`review(${item.id}): ${item.package}@${item.version}`,
				'--body',
				body,
			)
		} else {
			gh('pr', 'edit', String(existingPrs[0].number), '--body', body)
		}
		git('checkout', baseSha)
	}
}
