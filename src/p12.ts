/** @file PKCS#12 export for a server certificate and its private key. */
import { concat, seq, set, oid, octet, integer, tag, utf8, random, NULL, type Bytes } from './der.ts'

const iterations = 100_000
const pkcs = '1.2.840.113549.1'
const data = oid(`${pkcs}.7.1`)

/**
 * Construct the context-specific explicit wrapper used in the PKCS#12 structures.
 * @param value Encoded child element.
 */
const explicit = (value: Bytes) => tag(0xa0, value)

/**
 * Wrap bytes in a CMS ContentInfo of type data.
 */
const contentInfo = (value: Bytes) => seq(data, explicit(octet(value)))

/**
 * Encrypt one payload using PBES2 with a fresh salt and IV.
 * @param bytes Plaintext DER payload.
 * @param passwordKey Password imported as a PBKDF2 key.
 * @returns DER algorithm identifier and ciphertext.
 */
async function encrypt(bytes: Bytes, passwordKey: CryptoKey) {
	const salt = random(16)
	const iv = random(16)
	const key = await crypto.subtle.deriveKey(
		{ name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
		passwordKey, { name: 'AES-CBC', length: 256 }, false, ['encrypt']
	)
	const encrypted = await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, key, bytes)
	const prf = seq(oid('1.2.840.113549.2.9'), NULL)
	const pbkdf2 = seq(oid(`${pkcs}.5.12`), seq(octet(salt), integer(iterations), prf))
	const aes = seq(oid('2.16.840.1.101.3.4.1.42'), octet(iv))
	const algorithm = seq(oid(`${pkcs}.5.13`), seq(pbkdf2, aes))
	return { algorithm, bytes: new Uint8Array(encrypted) }
}

/**
 * Repeat input bytes to the next SHA-256 block boundary for the PKCS#12 MAC key derivation.
 */
function repeatToBlock(input: Bytes): Bytes {
	const result = new Uint8Array(Math.ceil(input.length / 64) * 64)
	for (let i = 0; i < result.length; i++) result[i] = input[i % input.length]
	return result
}

/**
 * Build the DER MacData over the authenticated safe.
 * @param safe Encoded AuthenticatedSafe.
 * @param password Password, which may be empty.
 */
async function macData(safe: Bytes, password: string): Promise<Bytes> {
	// RFC 7292 Appendix B uses null-terminated UTF-16BE for the MAC only.
	const salt = random(16)
	const encoded = new Uint8Array(2 * (password.length + 1))
	const view = new DataView(encoded.buffer)
	for (let i = 0; i < password.length; i++) view.setUint16(2 * i, password.charCodeAt(i))

	// A SHA-256 MAC key needs just the first KDF output block (diversifier 3).
	let digest: BufferSource = concat(new Uint8Array(64).fill(3), repeatToBlock(salt), repeatToBlock(encoded))
	for (let i = 0; i < iterations; i++) digest = await crypto.subtle.digest('SHA-256', digest)
	const key = await crypto.subtle.importKey('raw', digest, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
	const mac = await crypto.subtle.sign('HMAC', key, safe)
	const digestInfo = seq(seq(oid('2.16.840.1.101.3.4.2.1'), NULL), octet(new Uint8Array(mac)))
	return seq(digestInfo, octet(salt), integer(iterations))
}

/**
 * Package one matching certificate and private key into an encrypted PKCS#12 file.
 * @param cert DER X.509 server certificate.
 * @param key DER PKCS#8 private key.
 * @param password Export password, which may be empty.
 * @returns Binary PKCS#12 file.
 */
export async function createP12(cert: Bytes, key: Bytes, password: string): Promise<Bytes> {
	const passwordKey = await crypto.subtle.importKey('raw', utf8(password), 'PBKDF2', false, ['deriveKey'])
	const certId = new Uint8Array(await crypto.subtle.digest('SHA-256', cert), 0, 20)
	const localKeyId = set(seq(oid(`${pkcs}.9.21`), set(octet(certId))))
	const bag = (type: number, value: Bytes) => seq(oid(`${pkcs}.12.10.1.${type}`), explicit(value), localKeyId)
	const certBag = bag(3, seq(oid(`${pkcs}.9.22.1`), explicit(octet(cert))))
	const [certificate, privateKey] = await Promise.all([
		encrypt(seq(certBag), passwordKey),
		encrypt(key, passwordKey)
	])

	// CMS EncryptedData wraps the certificate. The private key is a shrouded PKCS#8 bag.
	const encryptedContent = seq(data, certificate.algorithm, tag(0x80, certificate.bytes))
	const certInfo = seq(oid(`${pkcs}.7.6`), explicit(seq(integer(0), encryptedContent)))
	const keyBag = bag(2, seq(privateKey.algorithm, octet(privateKey.bytes)))
	const safe = seq(certInfo, contentInfo(seq(keyBag)))
	return seq(integer(3), contentInfo(safe), await macData(safe, password))
}
