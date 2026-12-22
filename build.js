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
const legacyFiles = new Set(['app.js', 'styles.css', 'favicon.svg', 'LICENSE.txt', 'ssct.html.br', 'ssct.html.gz'])

/**
 * Render a Lucide icon as an SVG symbol for the page sprite.
 * @param {string} name Kebab-case icon name from the HTML template.
 * @returns {string} SVG symbol markup.
 */
function renderIcon(name) {
	const key = /** @type {keyof typeof icons} */ (
		name.split('-').map(word => word.charAt(0).toUpperCase() + word.slice(1)).join('')
	)
	const nodes = icons[key]
	if (!nodes) throw new Error(`Unknown Lucide icon: ${name}`)
	const shapes = nodes.map(([tag, attrs]) => {
		const props = Object.entries(attrs).map(([k, v]) => `${k}="${v}"`).join(' ')
		return `<${tag} ${props}/>`
	})
	return `<symbol id="i-${name}" viewBox="0 0 24 24">${shapes.join('')}</symbol>`
}

/**
 * Embed the bundled assets, icon sprite, and matching content security policy.
 * @param {string} html Source HTML template.
 * @param {string} script Bundled JavaScript, including license notices.
 * @param {string} styles Bundled CSS.
 * @param {Buffer} favicon SVG used as the favicon and header icon.
 * @returns {string} Standalone HTML that needs no external assets.
 */
function renderHtml(html, script, styles, favicon) {
	if (/<\/?script\b|<!--/i.test(script) || /<\/style\b/i.test(styles)) {
		throw new Error('An embedded asset contains an HTML delimiter')
	}
	const names = new Set(Array.from(html.matchAll(/<use\s+href=["']#i-([a-z0-9-]+)["']/g), ([, name]) => name))
	const sprite = `<svg hidden aria-hidden="true" width="0" height="0">${Array.from(names, renderIcon).join('')}</svg>`
	const icon = `data:image/svg+xml;base64,${favicon.toString('base64')}`
	const csp = `default-src 'none'; script-src ${assetHash(script)}; style-src ${assetHash(styles)}; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'`

	return html
		.replace(/>\s*\n\s*</g, '><')
		.replace(/<\/option>(?=<option|<\/select>)/g, '')
		.replace(/(<use href="#i-[a-z0-9-]+")><\/use>/g, '$1 />')
		.replace('<!-- SSCT_SCRIPT -->', () => `${sprite}<!-- SSCT_SCRIPT -->`)
		.replace(/(\s[\w-]+)="([a-zA-Z0-9#_.-]+)"(?=\s|>)/g, '$1=$2')
		.replace('{{SSCT_CSP}}', csp)
		.replaceAll('./favicon.svg', icon)
		.replace('<!-- SSCT_STYLES -->', () => `<style>${styles}</style>`)
		.replace('<!-- SSCT_SCRIPT -->', () => `<script>${script}</script>`)
}

/**
 * Create a CSP hash source for an inline asset.
 * @param {string} text Exact text to embed in the HTML.
 * @returns {string} Quoted SHA-256 source expression.
 */
function assetHash(text) {
	return `'sha256-${createHash('sha256').update(text).digest('base64')}'`
}

/**
 * Read a notice and normalize its line endings for embedding in a script.
 * @param {string} path Absolute path to the license file.
 * @returns {Promise<string>} License text without trailing whitespace.
 */
async function readLicense(path) {
	return (await readFile(path, 'utf8')).replace(/\r\n?/g, '\n').trimEnd()
}

/**
 * Collect the complete project and dependency licenses in display order.
 * @returns {Promise<string>} All license notices for the JavaScript banner.
 */
async function readLicenses() {
	const pq = resolve('@noble/post-quantum/ml-dsa.js')
	const resolvePQ = createRequire(pq).resolve
	const packages = {
		'@noble/curves': dirname(resolvePQ('@noble/curves/utils.js')),
		'@noble/hashes': dirname(resolvePQ('@noble/hashes/utils.js')),
		'@noble/post-quantum': dirname(pq),
		lucide: join(root, 'node_modules', 'lucide')
	}
	const texts = await Promise.all([
		readLicense(join(root, 'LICENSE.txt')),
		...Object.entries(packages).map(async ([name, dir]) => `${name}\n${await readLicense(join(dir, 'LICENSE'))}`)
	])
	return `${texts.join('\n\n')}\n`
}

/**
 * Check the output paths and size before writing files and removing old assets.
 * @param {Record<string, Buffer>} files Replacement files keyed by name at the root of dist.
 * @returns {Promise<number>} Total uncompressed size, including files left in place.
 */
async function writeDistribution(files) {
	await mkdir(dist, { recursive: true })
	if (!(await lstat(dist)).isDirectory()) throw new Error(`Not a regular output directory: ${dist}`)

	const outputs = Object.entries(files)
	const obsolete = []
	let size = 0
	for (const [name, contents] of outputs) {
		console.log(`${name}: ${contents.length} bytes`)
		size += contents.length
	}
	for (const entry of await readdir(dist, { recursive: true, withFileTypes: true })) {
		const path = join(entry.parentPath, entry.name)
		if (entry.parentPath === dist && (Object.hasOwn(files, entry.name) || legacyFiles.has(entry.name))) {
			if (!entry.isFile()) throw new Error(`Not a regular output file: ${path}`)
			if (legacyFiles.has(entry.name)) obsolete.push(path)
		} else if (!entry.isDirectory()) {
			size += (await lstat(path)).size
		}
	}
	if (size >= limit) throw new Error(`dist: ${size} bytes (must be under ${limit} bytes)`)

	await Promise.all(outputs.map(([name, contents]) => writeFile(join(dist, name), contents)))
	await Promise.all(obsolete.map(path => rm(path, { force: true })))
	return size
}

const tsc = join(dirname(resolve('typescript/package.json')), 'bin', 'tsc')
const typecheck = spawnSync(process.execPath, [tsc, '--project', join(root, 'tsconfig.json')], {
	stdio: 'inherit'
})
if (typecheck.error) throw typecheck.error
if (typecheck.status !== 0) process.exit(typecheck.status ?? 1)

const license = await readLicenses()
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
const script = bundle.outputFiles.find(file => basename(file.path) === 'app.js')?.text
const styles = bundle.outputFiles.find(file => basename(file.path) === 'styles.css')?.text
if (!script || !styles) throw new Error('Missing bundled JavaScript or CSS')
const size = await writeDistribution({
	'index.html': Buffer.from(renderHtml(html, script, styles, favicon)),
	'ssct.html': redirect
})
console.log(`dist: ${size} bytes uncompressed\n${new URL('./dist/index.html', import.meta.url)}`)
