// Helper for licenses.sh: runs inside the Node container with /web as the working directory.
// Prints one table row per production (non-dev) npm package, using each package's own metadata.
const { execSync } = require('node:child_process')
const path = require('node:path')

const dirs = execSync('npm ls --omit=dev --all --parseable', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] })
  .split('\n')
  .filter(Boolean)
  .slice(1)

const rows = new Set()
for (const dir of dirs) {
  try {
    const p = require(path.join(dir, 'package.json'))
    const lic = typeof p.license === 'string' ? p.license : (p.license && p.license.type) || 'UNKNOWN'
    rows.add(`| \`${p.name}\` | ${p.version} | ${lic} |`)
  } catch {
    rows.add(`| \`${path.basename(dir)}\` | ? | UNKNOWN |`)
  }
}
console.log([...rows].sort().join('\n'))
