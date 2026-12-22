import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { lstat, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'
import { icons } from 'lucide'

const root = fileURLToPath(new URL('.', import.meta.url))
const dist = join(root, 'dist')
const resolve = createRequire(import.meta.url).resolve
const limit = 100_000
const legacyFiles = new Set(['app.js', 'styles.css', 'favicon.svg', 'ssct.html.br', 'ssct.html.gz'])

function symbol(name) {
	const key = name.split('-').map(word => word[0].toUpperCase() + word.slice(1)).join('')
	const nodes = icons[key]
	if (!nodes) throw new Error(`Unknown Lucide icon: ${name}`)
	const shapes = nodes.map(([tag, attrs]) => {
		const props = Object.entries(attrs).map(([k, v]) => `${k}="${v}"`).join(' ')
		return `<${tag} ${props}/>`
	})
	return `<symbol id="i-${name}" viewBox="0 0 24 24">${shapes.join('')}</symbol>`
}

function page(html) {
	const names = new Set()
	for (const match of html.matchAll(/<use\s+href=["']#i-([a-z0-9-]+)["']/g)) names.add(match[1])
	const sprite = `<svg hidden aria-hidden="true" width="0" height="0">${Array.from(names, symbol).join('')}</svg>`
	return html
		.replace(/>\s*\n\s*</g, '><')
		.replace(/<\/option>(?=<option|<\/select>)/g, '')
		.replace(/(<use href="#i-[a-z0-9-]+")><\/use>/g, '$1 />')
		.replace('<!-- SSCT_SCRIPT -->', `${sprite}<!-- SSCT_SCRIPT -->`)
		.replace(/(\s[\w-]+)="([a-zA-Z0-9#_.-]+)"(?=\s|>)/g, '$1=$2')
}

function standalone(html, script, styles, favicon) {
	if (/<\/?script\b|<!--/i.test(script) || /<\/style\b/i.test(styles)) {
		throw new Error('An embedded asset contains an HTML delimiter')
	}
	const hash = source => `'sha256-${createHash('sha256').update(source).digest('base64')}'`
	const icon = ['data:', 'image/svg+xml;base64,', favicon.toString('base64')].join('')
	return page(html)
		.replace('{{SSCT_CSP}}', `default-src 'none'; script-src ${hash(script)}; style-src ${hash(styles)}; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'`)
		.replaceAll('./favicon.svg', icon)
		.replace('<!-- SSCT_STYLES -->', () => `<style>${styles}</style>`)
		.replace('<!-- SSCT_SCRIPT -->', () => `<script>${script}</script>`)
}

async function licenses() {
	const pq = resolve('@noble/post-quantum/ml-dsa.js')
	const resolvePQ = createRequire(pq).resolve
	const packages = [
		['@noble/curves', dirname(resolvePQ('@noble/curves/utils.js'))],
		['@noble/hashes', dirname(resolvePQ('@noble/hashes/utils.js'))],
		['@noble/post-quantum', dirname(pq)],
		['lucide', join(root, 'node_modules', 'lucide')]
	]
	const files = [[null, join(root, 'LICENSE.txt')], ...packages.map(([name, dir]) => [name, join(dir, 'LICENSE')])]
	const texts = await Promise.all(files.map(async ([name, path]) => {
		const text = (await readFile(path, 'utf8')).replace(/\r\n?/g, '\n').trimEnd()
		return name ? `${name}\n${text}` : text
	}))
	return `${texts.join('\n\n')}\n`
}

const tsc = join(dirname(resolve('typescript/package.json')), 'bin', 'tsc')
const typecheck = spawnSync(process.execPath, [tsc, '--project', join(root, 'tsconfig.json')], {
	stdio: 'inherit'
})
if (typecheck.error) throw typecheck.error
if (typecheck.status !== 0) process.exit(typecheck.status ?? 1)

const license = await licenses()
if (license.includes('*/')) throw new Error('A license contains a JavaScript block comment delimiter')

const [bundle, html, redirect, favicon] = await Promise.all([
	build({
		absWorkingDir: root,
		entryPoints: ['src/app.ts', 'src/styles.css'],
		outdir: dist,
		bundle: true,
		format: 'iife',
		platform: 'browser',
		target: 'es2022',
		charset: 'utf8',
		minify: true,
		legalComments: 'inline',
		banner: { js: `/*!\n${license}*/` },
		write: false
	}),
	readFile(join(root, 'src', 'index.html'), 'utf8'),
	readFile(join(root, 'public', 'ssct.html')),
	readFile(join(root, 'public', 'favicon.svg'))
])
const assets = new Map(bundle.outputFiles.map(file => [basename(file.path), file.text]))
const script = assets.get('app.js')
const styles = assets.get('styles.css')
if (!script || !styles) throw new Error('Missing bundled JavaScript or CSS')
const outputs = new Map([
	['index.html', Buffer.from(standalone(html, script, styles, favicon))],
	['ssct.html', redirect],
	['LICENSE.txt', Buffer.from(license)]
])

await mkdir(dist, { recursive: true })
if (!(await lstat(dist)).isDirectory()) throw new Error(`Not a regular output directory: ${dist}`)

const obsolete = []
let size = 0
for (const [name, contents] of outputs) {
	console.log(`${name}: ${contents.length} bytes`)
	size += contents.length
}
for (const entry of await readdir(dist, { recursive: true, withFileTypes: true })) {
	const path = join(entry.parentPath, entry.name)
	if (entry.parentPath === dist && (outputs.has(entry.name) || legacyFiles.has(entry.name))) {
		if (!entry.isFile()) throw new Error(`Not a regular output file: ${path}`)
		if (legacyFiles.has(entry.name)) obsolete.push(path)
	} else if (!entry.isDirectory()) {
		size += (await lstat(path)).size
	}
}
if (size >= limit) throw new Error(`dist: ${size} bytes (must be under ${limit} bytes)`)

await Promise.all(Array.from(outputs, ([name, contents]) => writeFile(join(dist, name), contents)))
await Promise.all(obsolete.map(path => rm(path, { force: true })))
console.log(`dist: ${size} bytes uncompressed\n${new URL('./dist/index.html', import.meta.url)}`)
