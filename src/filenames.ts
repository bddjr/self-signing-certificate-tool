/** @file Resolve download filenames and quote them for the PowerShell command. */

const reserved = /^(?:con|prn|aux|nul|(?:com|lpt)[1-9\u00b9\u00b2\u00b3])(?: *\.|$)/i

/** Resolve a single filename; an empty field restores the original name. */
export function outputFilename(value: string, original: string): string | undefined {
    const name = value.trim() || original
    if (/[<>:"/\\|?*\x00-\x1f]|\.$/.test(name) || reserved.test(name)) return
    return name
}

/** Quote literal filenames, including the single-quote variants PowerShell recognizes. */
export function unblockCommand(names: Iterable<string>): string {
    const paths = Array.from(names, name => `'${name.replace(/['\u2018-\u201b]/g, '$&$&')}'`)
    return paths.length ? `Unblock-File -LiteralPath ${paths.join(', ')}` : ''
}
