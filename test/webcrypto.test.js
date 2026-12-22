import assert from 'node:assert/strict'
import { verify, X509Certificate } from 'node:crypto'
import test from 'node:test'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { generateCA, importCA } from '../src/certificates.ts'
import { children, decode, fromFile, octet, seq } from '../src/der.ts'

const { subtle } = crypto
const ml = { cn: 'Test CA', validity: { amount: 1, unit: 'days' }, curve: 'ML-DSA-65' }
const supportsML = subtle.constructor.supports?.('generateKey', ml.curve)
const bytes = value => new TextEncoder().encode(value)
const reload = ca => importCA(bytes(ca.cert), bytes(ca.key))
const data = bytes('test message')

test('P-384 uses Web Crypto for key generation, export, key ID, signing and verification', async t => {
    const methods = ['generateKey', 'exportKey', 'digest', 'sign', 'verify']
    for (const method of methods) t.mock.method(subtle, method)
    const ca = await generateCA({ ...ml, curve: 'P-384' })
    for (const method of methods) assert.ok(subtle[method].mock.callCount(), method)
    assert.equal(subtle.generateKey.mock.calls[0].arguments[0].namedCurve, 'P-384')
    const root = new X509Certificate(ca.cert)
    assert.ok(root.verify(root.publicKey))
})

test('native ML-DSA-65 keys work with the offline signer', { skip: !supportsML }, async t => {
    const generate = t.mock.method(subtle, 'generateKey')
    const sign = t.mock.method(subtle, 'sign')
    const ca = await generateCA(ml)
    assert.ok(generate.mock.callCount() && sign.mock.callCount())
    const root = new X509Certificate(ca.cert)
    assert.ok(root.verify(root.publicKey))

    t.mock.method(subtle, 'importKey', unsupported)
    sign.mock.resetCalls()
    const imported = await reload(ca)
    assert.ok(verify(null, data, root.publicKey, await imported.sign(data)))
    assert.equal(sign.mock.callCount(), 0)
})

async function unsupported() {
    throw new DOMException('Unavailable', 'NotSupportedError')
}

test('ML-DSA-65 falls back when Web Crypto lacks generation and import', async t => {
    const generate = t.mock.method(subtle, 'generateKey', unsupported)
    const load = t.mock.method(subtle, 'importKey', unsupported)
    const ca = await generateCA(ml)
    const offline = await reload(ca)
    const signature = await offline.sign(data)
    assert.ok(generate.mock.callCount() && load.mock.callCount())
    assert.equal(signature.length, 3309)
    if (!supportsML) return

    t.mock.restoreAll()
    const root = new X509Certificate(ca.cert)
    assert.ok(root.verify(root.publicKey))
    assert.ok(verify(null, data, root.publicKey, signature))
    const sign = t.mock.method(subtle, 'sign')
    const native = await reload(ca)
    assert.ok(verify(null, data, root.publicKey, await native.sign(data)))
    assert.ok(sign.mock.callCount())
})

test('ML-DSA-65 propagates native operation failures and invalid public-key data', async t => {
    const ca = await generateCA(ml)
    const operation = new DOMException('Key generation failed', 'OperationError')
    t.mock.method(subtle, 'generateKey', async () => { throw operation })
    await assert.rejects(generateCA(ml), error => error === operation)

    const invalid = new DOMException('Invalid public key', 'DataError')
    t.mock.method(subtle, 'importKey', async () => { throw invalid })
    await assert.rejects(reload(ca), error => error === invalid)
})

test('ML-DSA-65 imports a consistent combined key on a native seed-only importer', { skip: !supportsML }, async t => {
    const generate = t.mock.method(subtle, 'generateKey', unsupported)
    const ca = await generateCA(ml)
    generate.mock.restore()
    const seedOnly = Buffer.from(fromFile(bytes(ca.key), true))
    const [version, algorithm, privateKey] = children(decode(seedOnly))
    const seed = decode(privateKey.value, 0x80).value
    const { secretKey } = ml_dsa65.keygen(seed)
    const combined = () => seq(version.raw, algorithm.raw, octet(seq(octet(seed), octet(secretKey))))

    const nativeImport = subtle.importKey
    const load = t.mock.method(subtle, 'importKey', async function (format, key, ...args) {
        if (format === 'pkcs8' && !seedOnly.equals(Buffer.from(key))) {
            throw new DOMException('Only seed format supported', 'DataError')
        }
        return nativeImport.call(this, format, key, ...args)
    })
    const sign = t.mock.method(subtle, 'sign')
    const root = new X509Certificate(ca.cert)
    const imported = await importCA(bytes(ca.cert), combined())
    assert.ok(verify(null, data, root.publicKey, await imported.sign(data)))
    assert.ok(load.mock.calls.some(({ arguments: [format, key] }) =>
        format === 'pkcs8' && seedOnly.equals(Buffer.from(key))))
    assert.ok(sign.mock.callCount(), 'the imported key must sign through Web Crypto')

    // Keep the seed and DER well-formed, but make the expanded key inconsistent.
    secretKey[0] ^= 1
    sign.mock.resetCalls()
    await assert.rejects(importCA(bytes(ca.cert), combined()), /inconsistent/i)
    assert.equal(sign.mock.callCount(), 0)
})
