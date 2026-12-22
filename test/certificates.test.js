import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createPrivateKey, X509Certificate } from 'node:crypto'
import { devNull } from 'node:os'
import test from 'node:test'
import { createSecureContext } from 'node:tls'
import { generateCA, generateServer, importCA, parseSAN } from '../src/certificates.ts'
import { describeError } from '../src/errors.ts'

const period = (amount, unit = 'days') => ({ amount, unit })
const authority = { cn: 'Test Root', validity: period(3970), curve: 'P-384' }
const server = { cn: 'Server', validity: period(397), curve: 'P-384', san: '', password: 'Test pass 42!' }
const curves = { 'P-384': 'secp384r1', 'P-521': 'secp521r1' }
const bytes = text => new TextEncoder().encode(text)

function checkPair({ cert, key }, { cn, curve, validity }) {
    assert.match(cert, /^-----BEGIN CERTIFICATE-----/)
    assert.match(key, /^-----BEGIN PRIVATE KEY-----/)
    const x509 = new X509Certificate(cert)
    assert.equal(x509.subject, `CN=${cn}`)
    assert.equal(x509.publicKey.asymmetricKeyDetails.namedCurve, curves[curve])
    assert.ok(x509.checkPrivateKey(createPrivateKey(key)))
    const lifetime = Date.parse(x509.validTo) - Date.parse(x509.validFrom)
    assert.equal(lifetime, validity.amount * 86_400_000)
    return x509
}

for (const [caCurve, serverCurve] of [
    ['P-384', 'P-521'], ['P-521', 'P-384'],
]) {
    test(`${caCurve} self-signed CA issues a ${serverCurve} server certificate`, async () => {
        const caOptions = { ...authority, curve: caCurve }
        const ca = await generateCA(caOptions)
        const root = checkPair(ca, caOptions)
        assert.ok(root.ca)
        assert.equal(root.subject, root.issuer)
        assert.ok(root.verify(root.publicKey))

        const options = { ...server, curve: serverCurve }
        const issued = await generateServer(ca, options)
        const leaf = checkPair(issued, options)
        assert.equal(leaf.ca, false)
        assert.ok(leaf.checkIssued(root))
        assert.ok(leaf.verify(root.publicKey))
        assert.notEqual(leaf.serialNumber, root.serialNumber)
        assert.ok(issued.p12 instanceof Uint8Array && issued.p12.length > 0)
    })
}

const mlDsa = 'ML-DSA-65'
const supportsML = crypto.subtle.constructor.supports?.('generateKey', mlDsa)
test('ML-DSA-65 CA round-trips and signs a server certificate', { skip: !supportsML }, async () => {
    const ca = await generateCA({ ...authority, curve: mlDsa })
    const root = new X509Certificate(ca.cert)
    assert.equal(root.publicKey.asymmetricKeyType, 'ml-dsa-65')
    assert.ok(root.checkPrivateKey(createPrivateKey(ca.key)))
    assert.ok(root.verify(root.publicKey))

    const imported = await importCA(bytes(ca.cert), bytes(ca.key))
    const issued = await generateServer(imported, { ...server, curve: mlDsa })
    const leaf = new X509Certificate(issued.cert)
    assert.equal(leaf.publicKey.asymmetricKeyType, 'ml-dsa-65')
    assert.ok(leaf.checkPrivateKey(createPrivateKey(issued.key)))
    assert.ok(leaf.verify(root.publicKey))
})

test('DNS, wildcard, IDN, IPv4 and IPv6 SANs resolve to the intended hosts', async () => {
    const ca = await generateCA(authority)
    const san = ' localhost \r\n\r\n*.svc.test\nb\u00fccher.test\n127.0.0.1\n[::1]\n2001:db8::9'
    const { cert } = await generateServer(ca, { ...server, san })
    const leaf = new X509Certificate(cert)
    for (const host of ['localhost', 'api.svc.test', 'xn--bcher-kva.test']) {
        assert.ok(leaf.checkHost(host), host)
    }
    assert.equal(leaf.checkHost('a.b.svc.test'), undefined)
    for (const ip of ['127.0.0.1', '::1', '2001:db8::9']) assert.ok(leaf.checkIP(ip), ip)
})

test('invalid SANs report their original line including blank lines', () => {
    for (const invalid of ['https://example.test', 'host.test:443', '999.0.0.1', '2001:::9', '127.1', 'a.*.test']) {
        assert.throws(() => parseSAN(`localhost\n\n${invalid}`), /\b3\b/, invalid)
    }
})

test('a SAN-only server certificate deduplicates equivalent DNS and IP names', async () => {
    const ca = await generateCA(authority)
    const san = 'EXAMPLE.test, example.test.\n127.0.0.1, 127.0.0.1\n[::1]\n0:0:0:0:0:0:0:1'
    const { cert } = await generateServer(ca, { ...server, cn: '', san })
    const leaf = new X509Certificate(cert)
    assert.equal(leaf.subject, '')
    assert.equal(leaf.subjectAltName.split(', ').length, 3)
    assert.ok(leaf.checkHost('example.test'))
    assert.ok(leaf.checkIP('127.0.0.1'))
    assert.ok(leaf.checkIP('::1'))
})

test('invalid names, validity periods and passwords are rejected', async () => {
    const ca = await generateCA(authority)
    for (const [unit, max] of [['days', 36500], ['months', 1199], ['years', 99]]) {
        for (const amount of [0, 1.5, max + 1, NaN, Infinity]) {
            const validity = period(amount, unit)
            const message = new RegExp(`${max} ${unit}`)
            await assert.rejects(generateCA({ ...authority, validity }), message)
            await assert.rejects(generateServer(ca, { ...server, validity }), message)
        }
    }
    await assert.rejects(generateCA({ ...authority, validity: period(1, 'weeks') }), { code: 'invalidValidityUnit' })
    await assert.rejects(generateCA({ ...authority, validity: period(100, 'years') }), error => {
        assert.equal(describeError(error, 'zh-CN'), '有效期只能输入 1 至 99 之间的整数（单位：年）。')
        return true
    })
    for (const cn of ['   ', 'a'.repeat(65), 'a\0b']) {
        await assert.rejects(generateCA({ ...authority, cn }), /common name/i)
        await assert.rejects(generateServer(ca, { ...server, cn }), /common name/i)
    }
    await assert.rejects(generateServer(ca, { ...server, password: 'x\0y' }), /password/i)
})

test('calendar durations clamp missing dates and preserve the UTC time', async t => {
    let now = 0
    t.mock.method(Date, 'now', () => now)
    for (const [start, validity, end] of [
        ['2027-01-31', period(1, 'months'), '2027-02-28'],
        ['2028-01-31', period(1, 'months'), '2028-02-29'],
        ['2028-01-31', period(2, 'months'), '2028-03-31'],
        ['2027-12-31', period(2, 'months'), '2028-02-29'],
        ['2028-02-29', period(1, 'years'), '2029-02-28'],
        ['2028-02-29', period(4, 'years'), '2032-02-29'],
        ['2096-02-29', period(4, 'years'), '2100-02-28'],
        ['2396-02-29', period(4, 'years'), '2400-02-29']
    ]) {
        const time = 'T23:45:12Z'
        now = Date.parse(start + time)
        const ca = await generateCA({ ...authority, validity })
        const cert = new X509Certificate(ca.cert)
        assert.equal(Date.parse(cert.validFrom), now)
        assert.equal(Date.parse(cert.validTo), Date.parse(end + time), `${start} + ${validity.amount} ${validity.unit}`)
    }
})

test('a server certificate uses its own calendar duration', async t => {
    const start = Date.UTC(2028, 0, 31, 8, 30)
    t.mock.method(Date, 'now', () => start)
    const ca = await generateCA({ ...authority, validity: period(2, 'years') })
    const issued = await generateServer(ca, { ...server, validity: period(1, 'months') })
    assert.equal(issued.capped, false)
    const leaf = new X509Certificate(issued.cert)
    assert.equal(Date.parse(leaf.validFrom), start)
    assert.equal(Date.parse(leaf.validTo), Date.UTC(2028, 1, 29, 8, 30))
})

test('a reimported P-521 CA caps validity across 2050 and cannot sign after expiry', async t => {
    const start = Date.UTC(2049, 11, 31)
    const end = Date.UTC(2050, 0, 2)
    let now = start
    t.mock.method(Date, 'now', () => now)
    const ca = await generateCA({ ...authority, curve: 'P-521', validity: period(2) })
    const root = new X509Certificate(ca.cert)
    assert.equal(Date.parse(root.validFrom), start)
    assert.equal(Date.parse(root.validTo), end)

    now = Date.UTC(2050, 0, 1)
    const imported = await importCA(bytes(ca.cert), bytes(ca.key))
    const issued = await generateServer(imported, { ...server, validity: period(1, 'years') })
    const leaf = new X509Certificate(issued.cert)
    assert.equal(issued.capped, true)
    assert.equal(Date.parse(leaf.validFrom), now)
    assert.equal(leaf.validTo, root.validTo)
    assert.ok(leaf.verify(root.publicKey))

    now = end
    await assert.rejects(generateServer(imported, server), /expired/i)
    await assert.rejects(importCA(bytes(ca.cert), bytes(ca.key)), /expired/i)
})

test('import detects certificate and key encodings independently', async () => {
    const ca = await generateCA(authority)
    const root = new X509Certificate(ca.cert)
    const key = createPrivateKey(ca.key)
    const pkcs8 = new Uint8Array(key.export({ type: 'pkcs8', format: 'der' }))
    const sec1 = new Uint8Array(key.export({ type: 'sec1', format: 'der' }))
    const der = new Uint8Array(root.raw)
    for (const [cert, secret] of [
        [bytes(ca.cert), bytes(ca.key)], [der, pkcs8], [der, bytes(ca.key)], [bytes(ca.cert), sec1],
    ]) {
        const imported = await importCA(cert, secret)
        const leaf = new X509Certificate((await generateServer(imported, server)).cert)
        assert.ok(leaf.checkIssued(root))
        assert.ok(leaf.verify(root.publicKey))
    }
})

test('import refuses a mismatched key, truncated DER and a non-CA certificate', async () => {
    const ca = await generateCA(authority)
    const other = await generateCA(authority)
    await assert.rejects(importCA(bytes(ca.cert), bytes(other.key)))
    await assert.rejects(importCA(new Uint8Array([0x30, 0x82]), bytes(ca.key)))
    const leaf = await generateServer(ca, server)
    await assert.rejects(importCA(bytes(leaf.cert), bytes(leaf.key)))
})

const candidates = ['openssl']
if (process.platform === 'win32') {
    for (const dir of ['mingw64', 'usr']) {
        candidates.push(`${process.env.ProgramFiles}/Git/${dir}/bin/openssl.exe`)
    }
}
const openssl = candidates.find(bin => spawnSync(bin, ['version']).status === 0)
const needsOpenSSL = { skip: openssl ? false : 'OpenSSL CLI unavailable' }

// Pass Unicode directly to Node's TLS library, independent of the Windows CLI code page.
for (const [kind, password] of [['empty', ''], ['Chinese', '\u6d4b\u8bd5\u5bc6\u7801']]) {
    test(`Node TLS imports PKCS#12 with ${kind} password`, async () => {
        const ca = await generateCA(authority)
        const { p12 } = await generateServer(ca, { ...server, password })
        const pfx = Buffer.from(p12)
        assert.doesNotThrow(() => createSecureContext({ pfx, passphrase: password }))
        assert.throws(() => createSecureContext({ pfx, passphrase: 'incorrect' }))
    })
}

function externalCA(algorithm, ...options) {
    // Let OpenSSL write the ephemeral key and certificate to the same pipe.
    const result = spawnSync(openssl, [
        'req', '-x509', '-newkey', algorithm, '-nodes', '-config', devNull, '-days', '1000',
        '-subj', '/O=SSCT/CN=External CA', '-addext', 'basicConstraints=critical,CA:TRUE', ...options,
    ])
    assert.equal(result.status, 0, result.stderr.toString())
    return result.stdout
}

for (const [curve, name] of [['P-224', 'secp224r1'], ['P-256', 'prime256v1']]) {
    test(`${curve} is not available for generation or CA import`, async t => {
        await assert.rejects(generateCA({ ...authority, curve }), /curve|algorithm/i)
        const ca = await generateCA(authority)
        await assert.rejects(generateServer(ca, { ...server, curve }), /curve|algorithm/i)
        if (!openssl) {
            t.diagnostic('CA import check requires the OpenSSL CLI')
            return
        }
        const bundle = externalCA('EC', '-pkeyopt', `ec_paramgen_curve:${name}`)
        assert.ok(new X509Certificate(bundle).ca)
        await assert.rejects(importCA(bundle, bundle), /curve|algorithm/i)
    })
}

for (const [algorithm, type] of [['rsa:2048', 'pkcs1'], ['ed25519', 'pkcs8']]) {
    test(`import an external ${algorithm} CA with a ${type} key`, needsOpenSSL, async () => {
        const bundle = externalCA(algorithm)
        const root = new X509Certificate(bundle)
        const key = createPrivateKey(bundle).export({ type, format: 'der' })
        const ca = await importCA(new Uint8Array(root.raw), new Uint8Array(key))
        const leaf = new X509Certificate((await generateServer(ca, server)).cert)
        assert.equal(leaf.issuer, root.subject)
        assert.ok(leaf.verify(root.publicKey))
    })
}

test('import a SEC1 key preceded by EC PARAMETERS', needsOpenSSL, async () => {
    const { cert, key } = await generateCA(authority)
    const params = spawnSync(openssl, ['ecparam', '-name', curves[authority.curve]], { encoding: 'utf8' })
    assert.equal(params.status, 0, params.stderr)
    assert.match(params.stdout, /^-----BEGIN EC PARAMETERS-----/)
    const sec1 = createPrivateKey(key).export({ type: 'sec1', format: 'pem' })
    const ca = await importCA(bytes(cert), bytes(params.stdout + sec1))
    const leaf = new X509Certificate((await generateServer(ca, server)).cert)
    assert.ok(leaf.verify(new X509Certificate(cert).publicKey))
})

test('import OpenSSL ML-DSA-65 combined private key and certificate PEM', needsOpenSSL, async t => {
    const algorithms = spawnSync(openssl, ['list', '-signature-algorithms'], { encoding: 'utf8' })
    if (!supportsML || !algorithms.stdout.includes(mlDsa)) {
        return t.skip('Requires ML-DSA-65 support in both Node and OpenSSL 3.5+')
    }
    // Re-exporting via Node would discard the expanded key and only test the seed.
    const bundle = externalCA(mlDsa)
    const root = new X509Certificate(bundle)
    const ca = await importCA(bundle, bundle)
    const leaf = new X509Certificate((await generateServer(ca, server)).cert)
    assert.equal(root.publicKey.asymmetricKeyType, 'ml-dsa-65')
    assert.ok(leaf.verify(root.publicKey))
})

test('OpenSSL extracts the matching certificate and private key from PKCS#12', needsOpenSSL, async () => {
    const ca = await generateCA(authority)
    const { cert, key, p12 } = await generateServer(ca, server)
    const unpack = password => spawnSync(openssl, ['pkcs12', '-nodes', '-passin', `pass:${password}`], {
        input: p12, encoding: 'utf8',
    })
    const result = unpack(server.password)
    assert.equal(result.status, 0, result.stderr)
    const leaf = new X509Certificate(cert)
    const certificates = result.stdout.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)
    assert.ok(certificates?.some(pem => new X509Certificate(pem).fingerprint256 === leaf.fingerprint256))
    assert.ok(createPrivateKey(result.stdout).equals(createPrivateKey(key)))
    assert.notEqual(unpack('incorrect').status, 0)
})
