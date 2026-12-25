import { z } from 'zod'

export const OSV_URL = 'https://api.osv.dev/v1/query'

export interface Vulnerability {
	readonly id: string
	readonly summary: string
	/** Listed by OSV as malware, not as an ordinary bug. */
	readonly malicious: boolean
}

const AnswerSchema = z.object({
	vulns: z.array(z.object({ id: z.string(), summary: z.string().optional() })).default([]),
})

export type FetchLike = (input: string | URL, init?: RequestInit) => Promise<Response>

/** Queries OSV for vulnerabilities affecting one npm package version. */
export async function findVulnerabilities(
	fetchImpl: FetchLike,
	name: string,
	version: string,
): Promise<Vulnerability[]> {
	const response = await fetchImpl(OSV_URL, {
		method: 'POST',
		headers: {
			'content-type': 'application/json',
			'user-agent': 'pluxum-registry',
		},
		body: JSON.stringify({ package: { ecosystem: 'npm', name }, version }),
		signal: AbortSignal.timeout(15_000),
	})
	if (!response.ok) throw new Error(`OSV answered ${response.status}`)
	const parsed = AnswerSchema.parse(await response.json())
	return parsed.vulns.map(({ id, summary }) => ({
		id,
		summary: summary ?? '',
		malicious: id.startsWith('MAL-'),
	}))
}
