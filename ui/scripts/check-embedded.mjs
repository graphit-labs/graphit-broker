// Fails when the committed admin page differs from a fresh build of ui/.
// Usage: npm run check:embedded
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'vite'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const committed = path.resolve(root, '../crates/broker-presence/assets/admin/index.html')
const out = mkdtempSync(path.join(tmpdir(), 'broker-admin-ui-'))
try {
  process.env.ADMIN_UI_OUT_DIR = out
  await build({ root, logLevel: 'warn' })
  const fresh = readFileSync(path.join(out, 'index.html'), 'utf8')
  if (fresh !== readFileSync(committed, 'utf8')) {
    console.error(`${path.relative(process.cwd(), committed)} is stale: run \`npm --prefix ui run build\` and commit it.`)
    process.exit(1)
  }
  console.log('The embedded admin page matches a fresh build.')
} finally {
  rmSync(out, { recursive: true, force: true })
}
