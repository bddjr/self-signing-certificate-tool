/** @file X.509 certificate creation, private CA import, and SAN validation. */
import { bits, check, children, decode, equal, fromFile, integer, octet, oid, pem, random, seq, set, tag, TRUE, utf8, type Bytes, type DerNode } from './der.ts'
import { CertificateError } from './errors.ts'
import { generateKey, signer, type GeneratedAlgorithm, type IssuerAlgorithm, type Signer } from './keys.ts'
import { createP12 } from './p12.ts'

export const validityLimits = { days: 36500, months: 1199, years: 99 } as const
export type ValidityUnit = keyof typeof validityLimits

interface ValidityPeriod {
    amount: number
    unit: ValidityUnit
}

export interface CertificateOptions {
    /** Common name. Required for a CA; a server can use SAN alone. */
    cn: string
    /** Requested validity in whole days, calendar months, or calendar years. */
    validity: ValidityPeriod
    curve: GeneratedAlgorithm
}

export interface ServerOptions extends CertificateOptions {
    san?: string
    /** PKCS#12 password, which defaults to empty. */
    password?: string
}

export interface CertificateResult {
    /** PEM certificate. */
    cert: string
    /** Unencrypted PKCS#8 PEM private key. */
    key: string
    /** First valid instant in milliseconds since the Unix epoch. */
    start: number
    /** Expiration instant in milliseconds since the Unix epoch. */
    end: number
    curve: IssuerAlgorithm
}

/** Signing material with the DER subject name and subject key identifier. */
export interface CertificateAuthority extends CertificateResult, Omit<Signer, 'key'> {
    subject: Bytes
    id: Bytes
}

export interface ServerCertificate extends CertificateResult {
    p12: Bytes
    /** Whether validity was shortened to the CA's expiration. */
    capped: boolean
}

const day = 86_400_000

/** Reject an unrecognized unit or a duration outside its whole-number range. */
export function validateValidity({ amount, unit }: ValidityPeriod) {
    check(Object.hasOwn(validityLimits, unit), 'invalidValidityUnit')
    const max = validityLimits[unit]
    if (!Number.isInteger(amount) || amount < 1 || amount > max) {
        throw new CertificateError('invalidValidity', { unit, max })
    }
}

/** Add a validated duration in UTC, clamping missing dates to the target month's last day. */
function validityEnd(start: number, { amount, unit }: ValidityPeriod): number {
    if (unit === 'days') return start + amount * day
    const end = new Date(start)
    const date = end.getUTCDate()
    const month = end.getUTCMonth() + amount * (unit === 'years' ? 12 : 1)
    end.setUTCMonth(month + 1, 0)
    return end.setUTCDate(Math.min(date, end.getUTCDate()))
}

/**
 * Encode an X.509 extension OID under 2.5.29.
 * @param id Final OID arc.
 */
const extId = (id: number) => oid(`2.5.29.${id}`)

/**
 * Wrap an encoded value in an X.509 extension.
 * @param id Final arc of the extension OID.
 * @param value DER extension contents.
 */
const extension = (id: number, value: Bytes, critical = false) => seq(extId(id), critical ? TRUE : [], octet(value))

/**
 * Decode textual DER contents used by the validity parser.
 */
const text = (data: Bytes) => new TextDecoder().decode(data)

/**
 * Expand a URL-normalized IPv6 address to its 16 network-order bytes.
 * @param host Canonical bracketed hostname from URL.
 */
function ipv6(host: string): number[] {
    const [left, right = ''] = host.slice(1, -1).split('::')
    const a = left ? left.split(':') : []
    const b = right ? right.split(':') : []
    const words = [...a, ...Array(8 - a.length - b.length).fill('0'), ...b]
    return words.flatMap(word => {
        const n = parseInt(word, 16)
        return [n >> 8, n & 255]
    })
}

/**
 * Normalize and encode one DNS name or IP address as an X.509 GeneralName.
 * @param input One trimmed SAN entry.
 * @returns Deduplication key and encoded name.
 */
function nameEntry(input: string): [string, Bytes] {
    check(!/[\s/@\\?#%]/.test(input))
    if (input.includes(':')) {
        const literal = input.startsWith('[') ? input : `[${input}]`
        check(/^\[[\da-f:.]+\]$/i.test(literal))
        const host = new URL(`https://${literal}`).hostname
        return [host, tag(0x87, ipv6(host))]
    }
    // URL normalizes international DNS names, but also accepts abbreviated IPs.
    const host = new URL(`https://${input}`).hostname.replace(/\.$/, '')
    if (/^[\d.]+$/.test(host)) {
        check(input === host && host.split('.').length === 4)
        return [host, tag(0x87, host.split('.').map(Number))]
    }
    const labels = host.replace(/^\*\./, '').split('.')
    check(host.length <= 253 && labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)))
    return [host, tag(0x82, utf8(host))]
}

/**
 * Parse SANs separated by newlines or commas. Equivalent normalized names are deduplicated.
 * @param san Text from the SAN field.
 * @returns DER GeneralName elements.
 * @throws CertificateError on an invalid entry (with its original line number) or too many distinct entries.
 */
export function parseSAN(san = ''): Bytes[] {
    const names = new Map<string, Bytes>()
    for (const [line, raw] of san.split(/\r?\n/).entries()) {
        if (!raw.trim()) continue
        try {
            for (const part of raw.split(',')) {
                const [name, value] = nameEntry(part.trim())
                names.set(name, value)
            }
        } catch {
            throw new CertificateError('invalidSanLine', { line: line + 1 })
        }
    }
    check(names.size <= 16384, 'tooManySanEntries')
    return [...names.values()]
}

/**
 * Encode an X.509 validity timestamp, using GeneralizedTime from 2050 onward.
 * @param ms Milliseconds since the Unix epoch.
 */
function encodeTime(ms: number): Bytes {
    const iso = new Date(ms).toISOString().replace(/\D/g, '').slice(0, 14)
    return iso.slice(0, 4) < '2050' ? tag(23, utf8(iso.slice(2) + 'Z')) : tag(24, utf8(iso + 'Z'))
}

/**
 * Parse a validity element and verify its canonical encoding.
 * @param node UTCTime or GeneralizedTime element.
 * @returns Milliseconds since the Unix epoch.
 */
function readTime(node: DerNode): number {
    let iso = text(node.value)
    if (node.type === 23) iso = (iso.slice(0, 2) < '50' ? '20' : '19') + iso
    check((node.type === 23 || node.type === 24) && /^\d{14}Z$/.test(iso))
    const ms = Date.parse(iso.replace(/(....)(..)(..)(..)(..)(..)/, '$1-$2-$3T$4:$5:$6'))
    check(Number.isFinite(ms) && equal(encodeTime(ms), node.raw))
    return ms
}

/**
 * Derive a subject key identifier from the public key bits in an SPKI.
 * @param spki DER SubjectPublicKeyInfo.
 * @returns First 20 bytes of the SHA-256 digest.
 */
async function keyId(spki: Bytes): Promise<Bytes> {
    const [, publicKey] = children(decode(spki, 48))
    return new Uint8Array(await crypto.subtle.digest('SHA-256', publicKey.value.subarray(1)), 0, 20)
}

/**
 * Reject a CA outside its current validity window.
 * @param ca Validity bounds in milliseconds since the Unix epoch.
 * @throws CertificateError if the CA is not yet valid or has expired.
 */
function validCA(ca: Pick<CertificateResult, 'start' | 'end'>) {
    const now = Date.now()
    check(ca.start <= now && now < ca.end, 'caNotValid')
}

/**
 * Import a CA and prove the private key matches. This does not establish trust in the CA's chain.
 * @param certFile PEM or DER CA certificate file.
 * @param keyFile PEM or DER file containing the unencrypted private key.
 */
export async function importCA(certFile: Bytes, keyFile: Bytes): Promise<CertificateAuthority> {
    const der = fromFile(certFile, false)
    const certificate = children(decode(der, 48))
    const [tbs, alg, sig] = certificate
    const fields = children(tbs)
    check(certificate.length === 3 && alg?.type === 48 && sig?.type === 3 && sig.value.length > 1)
    check(fields[0]?.type === 0xa0 && equal(fields[0].value, integer(2)) && equal(fields[2].raw, alg.raw))
    const [, , , , validity, subject, spki] = fields
    check(subject?.type === 48 && subject.value.length && spki?.type === 48)
    const [start, end] = children(validity).map(readTime)
    const block = fields.find(field => field.type === 0xa3)
    check(block, 'expectedCaCert')
    const extensions = children(decode(block.value, 48)).map(node => children(node))
    /**
     * Read an extension's contents, rejecting duplicate instances.
     * @param id Final OID arc.
     */
    const get = (id: number) => {
        const found = extensions.filter(items => equal(items[0].raw, extId(id)))
        if (!found.length) return
        const value = found[0].at(-1)
        check(found.length === 1 && value?.type === 4)
        return value.value
    }
    const constraints = get(19)
    const caFlag = constraints && children(decode(constraints, 48))[0]
    check(caFlag && equal(caFlag.raw, TRUE), 'notCaCert')
    const usage = get(15)
    if (usage) check(decode(usage, 3).value[1] & 4, 'caCannotSign')
    validCA({ start, end })
    const id = get(14)
    const issuer = await signer(spki.raw, fromFile(keyFile, true))
    // Prove possession without assuming that an imported CA is self-signed.
    await issuer.sign(random(32))
    return {
        ...issuer, subject: subject.raw, id: id ? decode(id, 4).value : await keyId(spki.raw),
        start, end, cert: pem('CERTIFICATE', der), key: pem('PRIVATE KEY', issuer.key)
    }
}

/**
 * Issue a self-signed CA or use the supplied CA to sign a server certificate.
 * @param options Names, key algorithm, validity and optional export password.
 * @param ca Existing issuer for a server certificate.
 */
function issue(options: CertificateOptions): Promise<CertificateAuthority>
function issue(options: ServerOptions, ca: CertificateAuthority): Promise<ServerCertificate>
async function issue(
    { cn, validity, curve, san, password = '' }: ServerOptions,
    ca?: CertificateAuthority
): Promise<CertificateAuthority | ServerCertificate> {
    cn = cn.trim()
    const names = ca ? parseSAN(san) : []
    check(cn || names.length, ca ? 'missingServerName' : 'missingCaName')
    check([...cn].length <= 64 && !/[\x00-\x1f\x7f]/.test(cn), 'invalidCommonName')
    validateValidity(validity)
    check(!password.includes('\0'), 'invalidPassword')
    if (ca) validCA(ca)
    const { spki, key } = await generateKey(curve)
    const subject = cn ? seq(set(seq(oid('2.5.4.3'), tag(12, utf8(cn))))) : seq()
    const id = await keyId(spki)
    const start = Math.floor(Date.now() / 1000) * 1000
    const requestedEnd = validityEnd(start, validity)
    const end = Math.min(requestedEnd, ca?.end ?? Infinity)
    check(end > start, 'caExpired')
    const issuer = ca ?? { ...await signer(spki, key), subject, id }
    const extensions = [
        extension(19, ca ? seq() : seq(TRUE), true),
        extension(15, ca ? bits([0x80], 7) : bits([0x06], 1), true),
        extension(14, octet(id)),
        extension(35, seq(tag(0x80, issuer.id)))
    ]
    if (ca) extensions.push(extension(37, seq(oid('1.3.6.1.5.5.7.3.1'))))
    if (names.length) extensions.push(extension(17, seq(...names), !cn))
    const tbs = seq(
        tag(0xa0, integer(2)), integer(random(16)), issuer.signature,
        issuer.subject, seq(encodeTime(start), encodeTime(end)), subject, spki,
        tag(0xa3, seq(...extensions))
    )
    const der = seq(tbs, issuer.signature, bits(await issuer.sign(tbs)))
    const result = { cert: pem('CERTIFICATE', der), key: pem('PRIVATE KEY', key), start, end, curve }
    if (!ca) return { ...issuer, ...result }
    return { ...result, p12: await createP12(der, key, password), capped: end < requestedEnd }
}

/**
 * Generate a new self-signed private CA.
 */
export const generateCA = (options: CertificateOptions) => issue(options)

/**
 * Sign a server certificate and export it as PEM and PKCS#12.
 * @param ca Issuer returned by CA generation or import.
 */
export const generateServer = (ca: CertificateAuthority, options: ServerOptions) => {
    check(ca, 'missingCa')
    return issue(options, ca)
}
