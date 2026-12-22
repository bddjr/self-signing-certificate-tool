/** @file Web Crypto key handling with an offline fallback for ML-DSA-65. */
import { bits, check, children, decode, equal, integer, NULL, octet, oid, random, seq, tag, type Bytes } from './der.ts'

type ECCurve = 'P-384' | 'P-521'
export type GeneratedAlgorithm = ECCurve | 'ML-DSA-65'
export type IssuerAlgorithm = GeneratedAlgorithm | 'RSA' | 'Ed25519'

/**
 * Sign bytes and verify the resulting signature against the issuer's public key.
 * @returns Signature bytes in the format expected by X.509.
 */
type SignBytes = (data: Bytes) => Promise<Bytes>

export interface Signer {
    sign: SignBytes
    curve: IssuerAlgorithm
    /** Unencrypted DER PKCS#8 private key. */
    key: Bytes
    /** DER signature AlgorithmIdentifier, not the signature value. */
    signature: Bytes
}

const ec = oid('1.2.840.10045.2.1')
const rsa = oid('1.2.840.113549.1.1.1')
const ed = oid('1.3.101.112')
const ml = oid('2.16.840.1.101.3.4.3.18')
const mlName = 'ML-DSA-65'
const curves: Record<ECCurve, Bytes> = {
    'P-384': oid('1.3.132.0.34'),
    'P-521': oid('1.3.132.0.35')
}

/**
 * Wrap a private key in an unencrypted PKCS#8 container.
 * @param alg DER key AlgorithmIdentifier.
 * @param privateKey Algorithm-specific private key bytes.
 */
const wrap = (alg: Bytes, privateKey: Bytes) => seq(integer(0), alg, octet(privateKey))

/**
 * Produce the seed-only PKCS#8 representation of an ML-DSA-65 key.
 * @param seed 32-byte key seed.
 */
const mlSeedKey = (seed: Bytes) => wrap(seq(ml), tag(0x80, seed))

/**
 * Initialize the bundled ML-DSA fallback only when a native operation or key format is unavailable.
 */
const loadML = async () => (await import('@noble/post-quantum/ml-dsa.js')).ml_dsa65

function hasErrorName(error: unknown, name: string): boolean {
    return typeof error === 'object' && error !== null && 'name' in error && error.name === name
}

/**
 * Generate a fresh key pair, preferring native Web Crypto.
 * @returns DER SPKI public key and DER PKCS#8 private key.
 */
export async function generateKey(curve: GeneratedAlgorithm): Promise<{spki: Bytes, key: Bytes}> {
    check(curve === mlName || Object.hasOwn(curves, curve), 'unsupportedAlgorithm')
    const algorithm: string | EcKeyGenParams = curve === mlName ? mlName : { name: 'ECDSA', namedCurve: curve }
    let pair
    try {
        pair = await crypto.subtle.generateKey(algorithm, true, ['sign', 'verify'])
    } catch (error) {
        if (curve !== mlName || !hasErrorName(error, 'NotSupportedError')) throw error
        const seed = random(32)
        const { publicKey } = (await loadML()).keygen(seed)
        return { spki: seq(seq(ml), bits(publicKey)), key: mlSeedKey(seed) }
    }
    check('publicKey' in pair && 'privateKey' in pair, 'unsupportedAlgorithm')
    const [spki, key] = await Promise.all([
        crypto.subtle.exportKey('spki', pair.publicKey),
        crypto.subtle.exportKey('pkcs8', pair.privateKey)
    ])
    return { spki: new Uint8Array(spki), key: new Uint8Array(key) }
}

/**
 * Encode the signature algorithm selected for the issuer's key.
 * @returns DER AlgorithmIdentifier.
 */
function signatureAlgorithm(curve: IssuerAlgorithm): Bytes {
    if (curve === 'RSA') return seq(oid('1.2.840.113549.1.1.11'), NULL)
    if (curve === 'Ed25519') return seq(ed)
    if (curve === mlName) return seq(ml)
    const suffix = curve === 'P-521' ? 4 : 3
    return seq(oid(`1.2.840.10045.4.3.${suffix}`))
}

/**
 * Create a native signing callback with a matching-key check.
 * @param pub Verification key.
 * @param priv Signing key.
 */
function nativeSign(algorithm: Algorithm | EcdsaParams, pub: CryptoKey, priv: CryptoKey): SignBytes {
    return async data => {
        const sig = new Uint8Array(await crypto.subtle.sign(algorithm, priv, data))
        check(await crypto.subtle.verify(algorithm, pub, sig, data), 'caKeyMismatch')
        if (algorithm.name !== 'ECDSA') return sig
        // Web Crypto uses fixed-width r || s. X.509 needs two DER INTEGERs.
        const half = sig.length / 2
        return seq(integer(sig.slice(0, half)), integer(sig.slice(half)))
    }
}

/**
 * Import standard EC, RSA or Ed25519 keys into Web Crypto.
 * @param spki DER public key.
 * @param key DER PKCS#8 private key.
 */
async function nativeSigner(curve: Exclude<IssuerAlgorithm, 'ML-DSA-65'>, spki: Bytes, key: Bytes): Promise<SignBytes> {
    const algorithm = curve === 'RSA' ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } :
        curve === 'Ed25519' ? { name: curve } :
        { name: 'ECDSA', namedCurve: curve, hash: curve === 'P-521' ? 'SHA-512' : 'SHA-384' }
    const pub = await crypto.subtle.importKey('spki', spki, algorithm, false, ['verify'])
    const priv = await crypto.subtle.importKey('pkcs8', key, algorithm, false, ['sign'])
    return nativeSign(algorithm, pub, priv)
}

/**
 * Decode the seed-only, expanded-only or combined ML-DSA private key representation.
 * @param inner Encoded value inside the PKCS#8 privateKey field.
 */
function mlComponents(inner: Bytes) {
    const value = decode(inner)
    let seed, expanded
    if (value.type === 48) {
        const pair = children(value)
        check(pair.length === 2 && pair.every(item => item.type === 4))
        seed = pair[0].value
        expanded = pair[1].value
    } else if (value.type === 0x80) seed = value.value
    else if (value.type === 4) expanded = value.value
    else check(false)
    if (seed) check(seed.length === 32)
    if (expanded) check(expanded.length === 4032)
    return { seed, expanded }
}

/**
 * Import ML-DSA keys with Web Crypto where possible, retaining support for all accepted key representations.
 * @param spki DER public key.
 * @param key DER PKCS#8 private key.
 * @param point Raw ML-DSA public key bytes from SPKI.
 * @param inner Encoded value inside the PKCS#8 privateKey field.
 */
async function mlSigner(spki: Bytes, key: Bytes, point: Bytes, inner: Bytes): Promise<SignBytes> {
    check(point.length === 1952)
    const { seed, expanded } = mlComponents(inner)
    let pub
    try {
        pub = await crypto.subtle.importKey('spki', spki, mlName, false, ['verify'])
    } catch (error) {
        if (!hasErrorName(error, 'NotSupportedError')) throw error
    }
    if (pub) {
        try {
            const priv = await crypto.subtle.importKey('pkcs8', key, mlName, false, ['sign'])
            return nativeSign({ name: mlName }, pub, priv)
        } catch (error) {
            // Some implementations only accept the seed-only RFC 9881 form.
            if (!hasErrorName(error, 'NotSupportedError') && !(expanded && hasErrorName(error, 'DataError'))) throw error
        }
    }

    check(seed || expanded)
    const dsa = await loadML()
    const { publicKey, secretKey } = expanded && !seed
        ? { publicKey: dsa.getPublicKey(expanded), secretKey: expanded }
        : dsa.keygen(seed)
    if (expanded && seed) check(equal(secretKey, expanded), 'inconsistentMlKey')
    check(equal(publicKey, point), 'caKeyMismatch')
    if (pub && expanded && seed) {
        try {
            const priv = await crypto.subtle.importKey('pkcs8', mlSeedKey(seed), mlName, false, ['sign'])
            return nativeSign({ name: mlName }, pub, priv)
        } catch (error) {
            if (!hasErrorName(error, 'NotSupportedError')) throw error
        }
    }
    return async data => {
        const signature = dsa.sign(data, secretKey)
        const valid = pub ? await crypto.subtle.verify(mlName, pub, signature, data) : dsa.verify(signature, data, point)
        check(valid, 'invalidMlKey')
        return signature
    }
}

/**
 * Prepare a signer using the issuer's public key, not the algorithm used to sign its certificate.
 * @param spki DER SubjectPublicKeyInfo from the issuer's certificate.
 * @param key Unencrypted DER private key in PKCS#8, PKCS#1 RSA or SEC1 EC form.
 * @returns Signer and normalized key. Key matching is checked when signing.
 */
export async function signer(spki: Bytes, key: Bytes): Promise<Signer> {
    const [algorithm, pub] = children(decode(spki, 48))
    const [type, param] = children(algorithm)
    check(pub?.type === 3 && pub.value[0] === 0)
    let curve: IssuerAlgorithm | undefined
    if (equal(type.raw, ec)) {
        curve = (Object.keys(curves) as ECCurve[]).find(name => param && equal(param.raw, curves[name]))
    } else if (equal(type.raw, rsa)) curve = 'RSA'
    else if (equal(type.raw, ed)) curve = 'Ed25519'
    else if (equal(type.raw, ml)) curve = mlName
    check(curve, 'unsupportedCaAlgorithm')

    let fields = children(decode(key, 48))
    check(fields[0]?.type === 2, 'expectedPrivateKey')
    // Traditional PKCS#1 RSA and SEC1 EC keys lack a PKCS#8 wrapper.
    if (fields[1]?.type === 2 || fields[1]?.type === 4) {
        check(fields[1].type === 2 ? curve === 'RSA' : Object.hasOwn(curves, curve))
        key = wrap(algorithm.raw, key)
        fields = children(decode(key, 48))
    }
    check(fields[2]?.type === 4)
    if (curve === mlName) {
        check(equal(algorithm.raw, seq(ml)) && equal(fields[1].raw, algorithm.raw), 'caAlgorithmMismatch')
        const sign = await mlSigner(spki, key, pub.value.subarray(1), fields[2].value)
        return { sign, curve, key, signature: signatureAlgorithm(curve) }
    }
    const sign = await nativeSigner(curve, spki, key)
    return { sign, curve, key, signature: signatureAlgorithm(curve) }
}
