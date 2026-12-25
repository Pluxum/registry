// Reads and sanitizes a plugin package README without any dependency on @pluxum/core.
import { open, readdir } from 'node:fs/promises'
import { resolve } from 'node:path'
import { Marked } from 'marked'
import sanitizeHtml from 'sanitize-html'

/** Characters kept of a README; the page links to the repository for the rest. */
export const README_MAX = 64 * 1024
/** Worst-case UTF-8 byte budget for `README_MAX + 1` code units plus an optional BOM. */
const README_READ_BYTES = (README_MAX + 1) * 4 + 4

const TABLE_CELLS_MAX = 5_000
const EMPHASIS_SCAN_MAX = 2_000_000

/** Slices UTF-16 text without splitting a surrogate pair at the boundary. */
function sliceText(text: string, max: number): string {
	if (text.length <= max) return text
	const code = text.charCodeAt(max - 1)
	const end = code >= 0xd800 && code <= 0xdbff ? max - 1 : max
	return text.slice(0, end)
}

export interface PackageReadme {
	/** Markdown as published, one character over `README_MAX` when it was cut; empty without one. */
	readonly source: string
	/** Where the package is in its repository, `''` for the top; relative links start there. */
	readonly directory: string
}

export const NO_README: PackageReadme = { source: '', directory: '' }

const README_NAMES = ['readme.md', 'readme.markdown', 'readme']
const DIRECTORY = /^(?:[\w@-][\w@.-]*\/)*[\w@-][\w@.-]*$/

/** Reads the README of the package unpacked at `root`; `repository` is that field of its package.json. */
export async function readReadme(root: string, repository: unknown): Promise<PackageReadme> {
	const files = await readdir(root, { withFileTypes: true })
	const [file] = README_NAMES.flatMap((name) =>
		files.filter((entry) => entry.isFile() && entry.name.toLowerCase() === name),
	)
	if (!file) return NO_README
	const handle = await open(resolve(root, file.name), 'r')
	let text: string
	try {
		const buffer = Buffer.allocUnsafe(README_READ_BYTES)
		let offset = 0
		while (offset < buffer.byteLength) {
			const { bytesRead } = await handle.read(buffer, offset, buffer.byteLength - offset, null)
			if (bytesRead === 0) break
			offset += bytesRead
		}
		text = new TextDecoder('utf-8').decode(buffer.subarray(0, offset), {
			stream: offset === buffer.byteLength,
		})
	} finally {
		await handle.close()
	}
	const directory: unknown =
		typeof repository === 'object' && repository !== null
			? Reflect.get(repository, 'directory')
			: undefined
	return {
		source: sliceText(text.replace(/^\uFEFF/, '').replaceAll('\0', ''), README_MAX + 1),
		directory: typeof directory === 'string' && DIRECTORY.test(directory) ? directory : '',
	}
}

/** Images come from the repository or GitHub's own uploads; other hosts would learn who reads. */
const IMAGE_HOSTS = new Set([
	'github.com',
	'raw.githubusercontent.com',
	'user-images.githubusercontent.com',
])

function parseUrl(href: string, base?: string): URL | null {
	return URL.canParse(href, base) ? new URL(href, base) : null
}

function addressesIn(repositoryUrl: string, directory: string) {
	const repository = parseUrl(repositoryUrl)
	const name = /^\/([\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/.exec(repository?.pathname ?? '')?.[1]
	const onGitHub = repository?.hostname === 'github.com' && name !== undefined
	const at = (root: string, file: string, href: string): URL | null => {
		if (!onGitHub) return parseUrl(href)
		if (/^\/(?!\/)/.test(href)) return parseUrl(`.${href}`, root)
		return parseUrl(href, `${root}${directory === '' ? '' : `${directory}/`}${file}`)
	}
	return {
		link(href: string): string | null {
			const url = at(`https://github.com/${name}/blob/HEAD/`, 'README.md', href)
			return url && ['https:', 'http:', 'mailto:'].includes(url.protocol) ? url.href : null
		},
		image(src: string): string | null {
			const url = at(`https://raw.githubusercontent.com/${name}/HEAD/`, '', src)
			if (url?.protocol !== 'https:' || !IMAGE_HOSTS.has(url.hostname)) return null
			if (url.hostname === 'github.com') {
				url.pathname = url.pathname.replace(/^(\/[^/]+\/[^/]+)\/blob\//, '$1/raw/')
			}
			return url.href
		},
	}
}

function renderMarkdown(source: string): string {
	const budget = { cells: TABLE_CELLS_MAX, emphasis: EMPHASIS_SCAN_MAX }
	const mayScan = (src: string): boolean => {
		if (!/^[*_~]/.test(src)) return true
		budget.emphasis -= src.length
		return budget.emphasis >= 0
	}
	const marked = new Marked(
		{ gfm: true },
		{
			async: false,
			tokenizer: {
				table(src) {
					const table = this.rules.block.table.exec(src)
					if (!table) return undefined
					const columns = (table[1] ?? '').split('|').length
					budget.cells -= columns * (table[0].split('\n').length - 1)
					return budget.cells >= 0 ? false : undefined
				},
				emStrong: (src) => (mayScan(src) ? false : undefined),
				del: (src) => (mayScan(src) ? false : undefined),
			},
		},
	)
	const rendered = marked.parse(source)
	return typeof rendered === 'string' ? rendered : ''
}

const kept = (name: string, value: string | undefined, pattern: RegExp): sanitizeHtml.Attributes =>
	value !== undefined && pattern.test(value) ? { [name]: value } : {}

const cell = (tagName: string, { align }: sanitizeHtml.Attributes): sanitizeHtml.Tag => ({
	tagName,
	attribs: kept('align', align, /^(?:left|center|right)$/),
})

const TAGS = [
	'p br hr h2 h3 h4 blockquote pre ul ol li',
	'table thead tbody tr th td details summary',
	'strong em del code kbd sub sup a img input span',
].flatMap((line) => line.split(' '))

/** Renders a package README into safe HTML; `null` when empty. */
export function renderReadme(readme: PackageReadme, repositoryUrl: string): string | null {
	const addresses = addressesIn(repositoryUrl, readme.directory)
	const html = sanitizeHtml(renderMarkdown(sliceText(readme.source, README_MAX)), {
		allowedTags: TAGS,
		allowedAttributes: {
			a: ['href', 'rel', 'target'],
			ol: ['start'],
			th: ['align'],
			td: ['align'],
			img: ['src', 'alt', 'width', 'height', 'loading', 'decoding', 'referrerpolicy'],
			input: ['type', 'checked', 'disabled'],
		},
		allowedSchemes: ['http', 'https', 'mailto'],
		allowProtocolRelative: false,
		transformTags: {
			h1: 'h2',
			h2: 'h3',
			h3: 'h4',
			h5: 'h4',
			h6: 'h4',
			b: 'strong',
			i: 'em',
			s: 'del',
			th: cell,
			td: cell,
			a: (tagName, { href }): sanitizeHtml.Tag => {
				const url = href === undefined ? null : addresses.link(href)
				if (url === null) return { tagName: 'span', attribs: {} }
				return {
					tagName,
					attribs: { href: url, target: '_blank', rel: 'nofollow ugc noopener' },
				}
			},
			img: (tagName, { src, alt = '', width, height }): sanitizeHtml.Tag => {
				const url = src === undefined ? null : addresses.image(src)
				if (url === null) return { tagName: 'span', attribs: {}, text: alt }
				return {
					tagName,
					attribs: {
						src: url,
						alt,
						...kept('width', width, /^\d{1,4}$/),
						...kept('height', height, /^\d{1,4}$/),
						loading: 'lazy',
						decoding: 'async',
						referrerpolicy: 'no-referrer',
					},
				}
			},
			input: (_, { type, checked }) =>
				type === 'checkbox'
					? {
							tagName: 'input',
							attribs: { type, disabled: '', ...(checked === undefined ? {} : { checked: '' }) },
						}
					: { tagName: 'span', attribs: {} },
		},
	}).trim()
	return html === '' ? null : html
}
