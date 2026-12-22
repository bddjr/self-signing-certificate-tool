/** @file DER and PEM helpers for the certificate and key structures used by the tool. */
import { CertificateError, type CertificateErrorCode } from './errors.ts'

export type Bytes = Uint8Array<ArrayBuffer>
type ByteSource = Uint8Array | number[]

export interface DerNode {
    /** Single-byte ASN.1 tag. */
    type: number
    /** View of the entire encoded element, including its tag and length. */
    raw: Bytes
    /** View of the contents only. */
    value: Bytes
}

/**
 * Encode text as UTF-8 bytes.
 */
export const utf8 = (text: string): Bytes => new TextEncoder().encode(text)

/**
 * Generate random bytes with Web Crypto.
 */
export const random = (size: number): Bytes => crypto.getRandomValues(new Uint8Array(size))

/** DER encoding of ASN.1 NULL. */
export const NULL = Uint8Array.of(5, 0)

/** Canonical DER encoding of ASN.1 BOOLEAN true. */
export const TRUE = Uint8Array.of(1, 1, 255)

/**
 * Copy byte sequences into one contiguous array.
 */
export function concat(...parts: ByteSource[]): Bytes {
    const out = new Uint8Array(parts.reduce((size, part) => size + part.length, 0))
    let at = 0
    for (const part of parts) {
        out.set(part, at)
        at += part.length
    }
    return out
}

/**
 * Convert an unsigned 32-bit integer to big-endian bytes without leading zeros.
 * @returns One zero byte for zero.
 */
function bytes(n: number): number[] {
    const out = []
    do {
        out.unshift(n & 255)
        n >>>= 8
    } while (n)
    return out
}

/**
 * Encode a DER element with a single-byte tag and definite length.
 * @param type ASN.1 tag octet.
 * @param parts Value bytes.
 */
export function tag(type: number, ...parts: ByteSource[]): Bytes {
    const value = concat(...parts)
    const length = bytes(value.length)
    if (value.length >= 128) length.unshift(128 + length.length)
    return concat([type], length, value)
}

/**
 * Wrap encoded elements in a DER SEQUENCE.
 */
export const seq = (...parts: ByteSource[]) => tag(48, ...parts)

/**
 * Wrap elements in a DER SET. The caller supplies elements in DER order.
 */
export const set = (...parts: ByteSource[]) => tag(49, ...parts)

/**
 * Wrap value bytes in a DER OCTET STRING.
 */
export const octet = (...parts: ByteSource[]) => tag(4, ...parts)

/**
 * Wrap already padded value bytes in a DER BIT STRING.
 * @param unused Number of unused bits in the last byte.
 */
export const bits = (data: ByteSource, unused = 0) => tag(3, [unused], data)

/**
 * Encode a nonnegative DER INTEGER with the required sign byte.
 * @param value Unsigned 32-bit integer or nonempty big-endian bytes.
 */
export function integer(value: number | ByteSource): Bytes {
    const data = typeof value === 'number' ? bytes(value) : value
    let start = 0
    while (start < data.length - 1 && data[start] === 0) start++
    return tag(2, data[start] & 128 ? [0] : [], data.slice(start))
}

/**
 * Encode a dotted-decimal object identifier in the range used by this tool.
 */
export function oid(id: string): Bytes {
    const [first, second, ...rest] = id.split('.').map(Number)
    const data = [40 * first + second]
    for (let n of rest) {
        const group = [n & 127]
        while (n >>>= 7) group.unshift(128 + (n & 127))
        data.push(...group)
    }
    return tag(6, data)
}

/**
 * Compare two byte sequences for structural equality.
 */
export const equal = (a: ByteSource, b: ByteSource) => a.length === b.length && a.every((v, i) => v === b[i])

/**
 * Reject invalid input with an error code that the UI can translate.
 * @param ok Condition tested for truthiness.
 * @throws CertificateError if the condition is falsy.
 */
export function check(ok: unknown, code: CertificateErrorCode = 'invalidEncoding'): asserts ok {
    if (!ok) throw new CertificateError(code)
}

/**
 * Read an element without copying so issuer names and identifiers retain their original bytes.
 * @param start First byte of the element.
 */
function read(data: Bytes, start: number): DerNode {
    let at = start
    const type = data[at++]
    let size = data[at++]
    if (size & 128) {
        const count = size & 127
        check(count > 0 && count <= 4 && data[at] !== 0)
        size = 0
        for (let i = 0; i < count; i++) size = size * 256 + data[at++]
        check(size >= 128)
    }
    const end = at + size
    check(end <= data.length)
    return { type, raw: data.subarray(start, end), value: data.subarray(at, end) }
}

/**
 * Decode a single element and reject trailing bytes.
 * @param type Required tag, if specified.
 * @throws CertificateError if the encoding or expected tag does not match.
 */
export function decode(data: Bytes, type?: number): DerNode {
    const node = read(data, 0)
    check(node.raw.length === data.length && (type == null || type === node.type))
    return node
}

/**
 * Decode the immediate children of a constructed DER element.
 * @param type Expected container tag, SEQUENCE by default.
 */
export function children(node: DerNode, type = 48): DerNode[] {
    check(node?.type === type)
    const list = []
    for (let at = 0; at < node.value.length;) {
        const child = read(node.value, at)
        at += child.raw.length
        list.push(child)
    }
    return list
}

/**
 * Encode nonempty DER bytes as PEM with 64-character base64 lines.
 * @param type PEM label, such as CERTIFICATE or PRIVATE KEY.
 */
export function pem(type: string, data: Bytes): string {
    let binary = ''
    for (let i = 0; i < data.length; i += 8192) {
        binary += String.fromCharCode(...data.subarray(i, i + 8192))
    }
    const lines = btoa(binary).match(/.{1,64}/g)
    check(lines)
    const b64 = lines.join('\n')
    return `-----BEGIN ${type}-----\n${b64}\n-----END ${type}-----\n`
}

/**
 * Extract DER from a binary or PEM file. Structural validation happens after extraction.
 * @param data File contents, up to 64 KiB.
 * @param isKey Whether to look for an unencrypted private key instead of a certificate.
 */
export function fromFile(data: Bytes, isKey: boolean): Bytes {
    check(data.length <= 65536, 'fileTooLarge')
    if (data[0] === 48) return data
    const pattern = isKey
        ? /-----BEGIN ((?:RSA |EC )?PRIVATE KEY)-----([\s\S]*?)-----END \1-----/
        : /-----BEGIN (CERTIFICATE)-----([\s\S]*?)-----END \1-----/
    const match = new TextDecoder().decode(data).match(pattern)
    check(match, isKey ? 'expectedPrivateKey' : 'expectedCaCert')
    return Uint8Array.from(atob(match[2]), c => c.charCodeAt(0))
}
