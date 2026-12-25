// Generates an Ed25519 key pair for signing Pluxum safety lists.
// Usage: node scripts/generate-key.mjs <kid>
import { generateKeyPairSync } from 'node:crypto'

const kid = process.argv[2] ?? ''
if (!/^[\w.-]+$/.test(kid)) {
	console.error('Usage: node scripts/generate-key.mjs <key id: letters, digits, "-", "_", ".">')
	process.exit(1)
}
const { x, d } = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' })
console.log(`Public key (for PLUXUM_SAFETY_LIST_KEYS / default keys):\n${kid}:${x}\n`)
console.log(`Private key JSON (for SAFETY_LIST_SIGNING_KEY secret or offline backup):\n${JSON.stringify({ kid, x, d })}`)
