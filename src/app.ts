/** @file Browser UI for certificate generation, CA import, downloads and preferences. */
import { generateCA, generateServer, importCA, parseSAN, validateValidity, validityLimits, type CertificateAuthority, type CertificateOptions, type CertificateResult, type ValidityUnit } from './certificates.ts'
import { random, type Bytes } from './der.ts'
import { CertificateError, describeError } from './errors.ts'
import { outputFilename, unblockCommand } from './filenames.ts'
import { resolveLanguage, text, type Locale, type MessageValues } from './i18n.ts'
import type { GeneratedAlgorithm } from './keys.ts'

type FormGroup = 'ca' | 'server'
type RenderText = (locale: Locale) => string
type DisplayResult = CertificateResult & {updated: number, p12?: Bytes, capped?: boolean}
type CachedCA = CertificateAuthority & {settings?: string, updated: number}

/** Look up a required element in the bundled page markup. */
function byId<T extends HTMLElement = HTMLElement>(id: string): T {
    const node = document.getElementById(id)
    if (!node) throw new Error(`Missing element: ${id}`)
    return node as T
}

/** Look up a named control in one of the bundled forms. */
function field<T extends Element | RadioNodeList>(form: HTMLFormElement, name: string): T {
    const control = form.elements.namedItem(name)
    if (!control) throw new Error(`Missing form control: ${name}`)
    return control as T
}

if (location.protocol === 'file:') {
    // The inline script runs last, before the app changes the page or accepts any input.
    const original = '<!doctype html>\n' + document.documentElement.outerHTML
    const offlineDownload = byId<HTMLAnchorElement>('download-html')
    offlineDownload.addEventListener('click', event => {
        event.preventDefault()
        download(offlineDownload.download, original, 'text/html;charset=utf-8')
    })
}

const caForm = byId<HTMLFormElement>('ca-form')
const serverForm = byId<HTMLFormElement>('server-form')
const caMode = field<RadioNodeList>(caForm, 'ca-mode')
const password = field<HTMLInputElement>(serverForm, 'password')
const serverSAN = field<HTMLTextAreaElement>(serverForm, 'san')
const dialog = byId<HTMLDialogElement>('curve-warning')
const notice = byId('notice')

/** PEM and PKCS#12 output held in memory under its download filename. */
const files = new Map<string, string | Bytes>()
const filenameInputs = new Map(Array.from(
    document.querySelectorAll<HTMLInputElement>('[data-filename]'), input => [input.defaultValue, input]
))
const filenames = new Map<string, string>()

/** Dynamic UI text to refresh when the language changes. */
const liveText = new Map<HTMLElement, RenderText>()

/** Check whether the current CA source is an imported certificate. */
const importing = () => caMode.value === 'import'

/**
 * Defer translation so feedback already on screen can follow a language change.
 * @param key Translation key.
 * @param values Named placeholder values.
 */
const message = (key: string, values?: MessageValues): RenderText => locale => text(locale, key, values)

let language: Locale = 'en'
let busy = false

let generated: CachedCA | undefined
let imported: CachedCA | undefined
let noticeTimer: number | undefined

/** Display and track dynamic text, or clear it if the renderer is absent. */
function setLiveText(node: HTMLElement, render?: RenderText) {
    if (render) liveText.set(node, render)
    else liveText.delete(node)
    node.textContent = render?.(language) ?? ''
}

/**
 * Show a temporary localized notification.
 * @param key Translation key.
 * @param values Named placeholder values.
 */
function notify(key: string, values?: MessageValues) {
    clearTimeout(noticeTimer)
    setLiveText(notice, message(key, values))
    notice.hidden = false
    noticeTimer = setTimeout(() => {
        notice.hidden = true
        setLiveText(notice)
    }, 3000)
}

/**
 * Update a form's feedback text and visual state.
 * @param render Omit to clear the status.
 */
function status(group: FormGroup, render?: RenderText, kind: '' | 'success' | 'warning' | 'error' = '') {
    const node = byId(`${group}-status`)
    node.dataset.kind = kind
    setLiveText(node, render)
}

/** Show or clear a result, including its timestamp, expiry status and file actions. */
function results(group: FormGroup, result?: DisplayResult) {
    const time = byId<HTMLTimeElement>(`${group}-time`)
    const updated = result && new Date(result.updated)
    setLiveText(time, updated && (locale => updated.toLocaleString(locale)))
    time.dateTime = time.title = updated ? updated.toISOString() : ''
    const form = byId(`${group}-form`)
    for (const button of form.querySelectorAll<HTMLButtonElement>('[data-file]')) {
        const name = button.dataset.file
        if (!name) continue
        const format = name.endsWith('.crt') ? 'cert' : name.endsWith('.key') ? 'key' : 'p12'
        const value = result?.[format]
        if (value) files.set(name, value)
        else files.delete(name)
        button.disabled = !value
    }
    if (!result) return status(group)
    const { curve, capped, end } = result
    status(group, locale => text(locale, capped ? 'limitedByCa' : 'expires', {
        curve, date: new Date(end).toLocaleDateString(locale)
    }), capped ? 'warning' : 'success')
}

/** Read the common certificate settings from either form. */
function settings(form: HTMLFormElement): CertificateOptions {
    return {
        cn: field<HTMLInputElement>(form, 'cn').value.trim(),
        validity: {
            amount: field<HTMLInputElement>(form, 'duration').valueAsNumber,
            unit: field<HTMLSelectElement>(form, 'validity-unit').value as ValidityUnit
        },
        curve: field<HTMLSelectElement>(form, 'curve').value as GeneratedAlgorithm
    }
}

/** Return the imported CA or the generated CA if its settings have not changed. */
function currentCA(): CachedCA | undefined {
    if (importing()) return imported
    if (generated?.settings === JSON.stringify(settings(caForm))) return generated
}

/** Update the CA mode and invalidate server output when its issuer changes. */
function refreshCA() {
    byId('ca-build').hidden = importing()
    byId('ca-import').hidden = !importing()
    const label = byId('ca-submit').querySelector('span')
    if (label) setLiveText(label, message(importing() ? 'validateCa' : 'generateCa'))
    results('ca', currentCA())
    results('server')
}

/**
 * Request confirmation for a key algorithm with compatibility caveats.
 * @param ca Whether the choice is for the CA rather than the server.
 * @returns Immediate approval for standard choices, otherwise the dialog result.
 */
function confirmCurve(curve: string, ca: boolean): true | Promise<boolean> {
    let warning
    if (curve === 'P-521') warning = ca ? 'caP521Warning' : 'serverP521Warning'
    else if (curve === 'ML-DSA-65') warning = 'mlWarning'
    else return true
    setLiveText(byId('curve-warning-title'), message(ca ? 'caWarningTitle' : 'serverWarningTitle', { curve }))
    setLiveText(byId('curve-warning-message'), message(warning))
    return new Promise(resolve => {
        // A previous dialog's close event can arrive after the next choice opens.
        dialog.onsubmit = event => {
            event.preventDefault()
            dialog.close()
            resolve(event.submitter instanceof HTMLButtonElement && event.submitter.value === 'continue')
        }
        dialog.oncancel = () => resolve(false)
        dialog.showModal()
    })
}

for (const form of [caForm, serverForm]) {
    const curve = field<HTMLSelectElement>(form, 'curve')
    const duration = field<HTMLInputElement>(form, 'duration')
    const validityUnit = field<HTMLSelectElement>(form, 'validity-unit')
    const amounts: Record<ValidityUnit, string> = form === caForm
        ? { days: '3650', months: '120', years: duration.defaultValue }
        : { days: duration.defaultValue, months: '13', years: '1' }
    let previousUnit = validityUnit.value as ValidityUnit
    duration.max = String(validityLimits[previousUnit])
    validityUnit.addEventListener('input', () => {
        amounts[previousUnit] = duration.value
        previousUnit = validityUnit.value as ValidityUnit
        duration.max = String(validityLimits[previousUnit])
        duration.value = amounts[previousUnit]
    })
    let previous = curve.value = 'P-384'
    const invalidate = () => form === caForm ? refreshCA() : results('server')
    curve.addEventListener('change', async () => {
        if (!await confirmCurve(curve.value, form === caForm)) {
            curve.value = previous
            return
        }
        previous = curve.value
        invalidate()
    })
    form.addEventListener('input', event => {
        if (event.target === curve) return
        if (event.target instanceof HTMLInputElement) {
            if (event.target.hasAttribute('data-filename')) return updateFilenames()
            if (event.target.type === 'file') imported = undefined
        }
        invalidate()
    })
    form.addEventListener('submit', event => {
        event.preventDefault()
        if (!busy && !dialog.open) run(form === serverForm)
    })
}

for (const input of byId('ca-import').querySelectorAll<HTMLInputElement>('input[type=file]')) {
    const zone = input.parentElement
    const name = zone?.querySelector('.file-name')
    if (!zone || !name) continue
    input.addEventListener('input', () => { name.textContent = input.files?.[0]?.name ?? '' })
    zone.addEventListener('dragover', event => {
        if (!event.dataTransfer?.types.includes('Files')) return
        event.preventDefault()
        event.dataTransfer.dropEffect = 'copy'
        zone.classList.add('dragging')
    })
    zone.addEventListener('dragleave', () => zone.classList.remove('dragging'))
    zone.addEventListener('drop', event => {
        zone.classList.remove('dragging')
        if (!event.dataTransfer?.types.includes('Files')) return
        event.preventDefault()
        const selected = event.dataTransfer.files
        if (selected.length > 1) return notify('oneFile')
        if (!selected.length) return
        input.files = selected
        input.dispatchEvent(new Event('input', { bubbles: true }))
        input.dispatchEvent(new Event('change', { bubbles: true }))
    })
}

/**
 * Read the selected file without uploading it or replacing its original bytes.
 * @param id File input ID.
 * @param missing Error code if no file is selected.
 * @throws CertificateError if no file is selected or it exceeds the size limit.
 */
async function loadFile(id: string, missing: 'selectCaCert' | 'selectCaKey'): Promise<Bytes> {
    const file = byId<HTMLInputElement>(id).files?.[0]
    if (!file) throw new CertificateError(missing)
    if (file.size > 65536) throw new CertificateError('fileTooLarge')
    return new Uint8Array(await file.arrayBuffer())
}

/**
 * Generate or import the selected CA, then refresh its downloadable output.
 * @returns Validated issuer, with its display timestamp set.
 */
async function prepareCA(): Promise<CachedCA> {
    let result: CachedCA
    if (importing()) {
        // A rejected or canceled recheck must not leave a hidden signer active.
        imported = undefined
        const cert = await loadFile('ca-cert-file', 'selectCaCert')
        const key = await loadFile('ca-key-file', 'selectCaKey')
        const ca = await importCA(cert, key)
        if (!await confirmCurve(ca.curve, true)) throw new CertificateError('caImportCanceled')
        imported = result = { ...ca, updated: Date.now() }
    } else {
        const options = settings(caForm)
        generated = undefined
        generated = result = { ...await generateCA(options), settings: JSON.stringify(options), updated: Date.now() }
    }
    results('ca', result)
    return result
}

/**
 * Process a form submission while keeping both forms inert and reporting progress.
 * @param server Whether to issue a server certificate, preparing a CA if needed.
 */
async function run(server: boolean): Promise<void> {
    let group: FormGroup = server ? 'server' : 'ca'
    busy = true
    caForm.inert = serverForm.inert = true
    const submit = byId<HTMLButtonElement>(`${group}-submit`)
    submit.disabled = true
    results('server')
    try {
        const san = serverSAN.value
        const options = server ? settings(serverForm) : undefined
        if (options) {
            validateValidity(options.validity)
            parseSAN(san)
        }
        let ca = currentCA()
        if (!server || !ca) {
            group = 'ca'
            results('ca')
            status(group, message(importing() ? 'checkingFiles' : 'generatingCa'))
            ca = await prepareCA()
        }
        if (options) {
            group = 'server'
            status(group, message('signing'))
            const issued = await generateServer(ca, { ...options, san, password: password.value })
            results(group, { ...issued, updated: Date.now() })
        }
    } catch (error) {
        status(group, locale => describeError(error, locale), 'error')
        if (server && group === 'ca') status('server', message('checkCa'), 'error')
    } finally {
        busy = false
        caForm.inert = serverForm.inert = false
        submit.disabled = false
    }
}

/**
 * Download in-memory output using a temporary local object URL.
 * @param name Suggested download filename.
 * @param data PEM text or binary PKCS#12 data.
 * @param type MIME type of the file to download.
 */
function download(name: string, data: string | Bytes, type = 'application/octet-stream') {
    const link = document.createElement('a')
    link.href = URL.createObjectURL(new Blob([data], { type }))
    link.download = name
    link.click()
    setTimeout(() => URL.revokeObjectURL(link.href), 30000)
}

document.addEventListener('click', async event => {
    if (!(event.target instanceof Element)) return
    const button = event.target.closest<HTMLButtonElement>('[data-file]')
    if (!button || button.disabled || busy) return
    const { file, action } = button.dataset
    if (!file) return
    const data = files.get(file)
    if (!data) return
    const name = filenames.get(file)
    if (action === 'download') {
        if (name) download(name, data)
        else filenameInputs.get(file)?.reportValidity()
        return
    }
    if (typeof data !== 'string') return
    try {
        await navigator.clipboard.writeText(data)
        notify('copied', { name: name ?? file })
    } catch {
        notify('clipboardUnavailable')
    }
})

/** Read a local preference if the browser allows storage for this page. */
function storedPreference(key: string): string | null {
    try { return localStorage.getItem(key) } catch { return null }
}

/** Persist a UI preference without failing when local storage is unavailable. */
function rememberPreference(key: string, value: string) {
    try { localStorage.setItem(key, value) } catch {
        // The selection still applies to the current page.
    }
}

const themes = document.querySelectorAll<HTMLButtonElement>('[data-theme-preference]')
const themeKey = 'ssct-theme'

/**
 * Apply the theme and update the pressed state of the theme buttons.
 * @param theme Stored or selected theme. Unrecognized values follow the system.
 */
function setTheme(theme: string | null) {
    const root = document.documentElement
    if (theme === 'light' || theme === 'dark') root.dataset.theme = theme
    else {
        delete root.dataset.theme
        theme = 'system'
    }
    for (const button of themes) {
        button.setAttribute('aria-pressed', String(button.dataset.themePreference === theme))
    }
}

setTheme(storedPreference(themeKey))
for (const button of themes) {
    button.addEventListener('click', () => {
        const theme = button.dataset.themePreference
        if (!theme) return
        setTheme(theme)
        rememberPreference(themeKey, theme)
    })
}

/**
 * Keep an icon button's tooltip and accessible name in sync.
 * @param label Localized button name.
 */
function setButtonLabel(button: HTMLElement, label: string) {
    button.title = label
    button.setAttribute('aria-label', label)
}

/** Validate download names without discarding the generated files. */
function updateFilenames() {
    const entries = Array.from(filenameInputs, ([file, input]) => ({
        file, input, name: outputFilename(input.value, file)
    }))
    const counts = new Map<string, number>()
    for (const { name } of entries) {
        if (!name) continue
        const key = name.toLowerCase()
        counts.set(key, (counts.get(key) ?? 0) + 1)
    }
    filenames.clear()
    for (const { file, input, name } of entries) {
        const issue = !name ? 'invalidFilename' : (counts.get(name.toLowerCase()) ?? 0) > 1 ? 'duplicateFilename' : ''
        const label = text(language, 'outputFilename', { name: file })
        const error = issue ? text(language, issue) : ''
        input.placeholder = file
        input.setAttribute('aria-label', label)
        input.setAttribute('aria-invalid', String(!!error))
        input.title = error || label
        input.setCustomValidity(error)
        if (name && !error) filenames.set(file, name)
    }
    for (const button of document.querySelectorAll<HTMLButtonElement>('[data-file]')) {
        const { action, file } = button.dataset
        if (!file) continue
        const key = action === 'copy' ? 'copyFile' : 'downloadFile'
        setButtonLabel(button, text(language, key, { name: filenames.get(file) ?? file }))
    }
    byId('unblock-command').textContent = unblockCommand(filenames.values())
}

/** Localize the password toggle for its current visibility state. */
function updatePasswordLabel() {
    const key = password.type === 'text' ? 'hidePassword' : 'showPassword'
    setButtonLabel(byId('password-visibility'), text(language, key))
}

/** Toggle password masking without changing the existing password. */
function showPassword(visible: boolean) {
    password.type = visible ? 'text' : 'password'
    updatePasswordLabel()
}
byId('password-visibility').onclick = () => showPassword(password.type === 'password')

/**
 * Generate a clipboard-friendly password from Web Crypto random bytes.
 * @returns Base64 password without padding.
 */
const randomPassword = () => btoa(String.fromCharCode(...random(15)))
byId('password-random').onclick = () => {
    password.value = randomPassword()
    showPassword(true)
    results('server')
}

const languageSelect = byId<HTMLSelectElement>('language-select')
const languageKey = 'ssct-language'

/** Relocalize static and live UI text without changing form values, imported files or issued certificates. */
function updateLanguage() {
    const hints = navigator.languages?.length ? navigator.languages : [navigator.language]
    const browserLanguage = resolveLanguage('auto', hints)
    language = resolveLanguage(languageSelect.value, [browserLanguage])
    document.documentElement.lang = language
    const auto = languageSelect.querySelector('[value=auto]')
    if (auto) {
        auto.textContent = text(language, 'followBrowser', {
            language: text(language, browserLanguage === 'zh-CN' ? 'chinese' : 'english')
        })
    }
    for (const node of document.querySelectorAll<HTMLElement>('[data-i18n]')) {
        const key = node.dataset.i18n
        if (key) node.textContent = text(language, key)
    }
    for (const [data, attribute] of [['data-i18n-label', 'aria-label'], ['data-i18n-title', 'title']]) {
        for (const node of document.querySelectorAll(`[${data}]`)) {
            const key = node.getAttribute(data)
            if (key) node.setAttribute(attribute, text(language, key))
        }
    }
    updateFilenames()
    updatePasswordLabel()
    // Refresh the text of existing results without resetting any form state.
    for (const [node, render] of liveText) node.textContent = render(language)
}

const savedLanguage = storedPreference(languageKey)
languageSelect.value = savedLanguage === 'en' || savedLanguage === 'zh-CN' ? savedLanguage : 'auto'
languageSelect.addEventListener('change', () => {
    rememberPreference(languageKey, languageSelect.value)
    updateLanguage()
})
window.addEventListener('languagechange', updateLanguage)
updateLanguage()

if (globalThis.crypto?.subtle) {
    password.value = randomPassword()
    refreshCA()
} else {
    byId('init-error').hidden = false
    setLiveText(byId('init-error'), message('noWebCrypto'))
    caForm.inert = serverForm.inert = true
}
