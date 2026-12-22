/** @file Stable certificate error codes and their English and Simplified Chinese messages. */
import type { ValidityUnit } from './certificates.ts'
import { labels } from './labels.ts'

const fallback = [
    'Unable to read this certificate or key. Check its format and algorithm.',
    '无法读取证书或密钥。请检查文件格式和密钥算法。'
]

const messages = {
    invalidEncoding: ['Invalid certificate or key encoding.', '证书或密钥的编码格式无效。'],
    fileTooLarge: ['File exceeds 64 KB.', '文件大小不能超过 64 KB。'],
    expectedPrivateKey: ['Expected an unencrypted private key.', '请选择未加密的私钥。'],
    expectedCaCert: ['Expected a CA certificate.', '请选择 CA 证书。'],
    invalidSanLine: ['SAN line {line} is invalid. Enter a DNS name or IP address.', '第 {line} 行 SAN 无效。请输入 DNS 名称或 IP 地址。'],
    tooManySanEntries: ['At most 16384 distinct SAN entries are supported.', '最多支持 16384 个不同的 SAN 条目。'],
    caNotValid: ['CA certificate is expired or not yet valid.', 'CA 证书已过期或尚未生效。'],
    notCaCert: ['Certificate is not a CA.', '此证书不是 CA 证书。'],
    caCannotSign: ['CA key usage does not allow signing certificates.', '此 CA 证书的密钥用途不允许签发证书。'],
    missingServerName: ['Enter a common name or SAN.', '请输入通用名称或证书使用者可选名称（SAN）。'],
    missingCaName: ['Enter a CA common name.', '请输入 CA 通用名称。'],
    invalidCommonName: ['Common name must be at most 64 printable characters.', '通用名称最多可包含 64 个可打印字符。'],
    invalidValidity: [
        'Validity must be a whole number from 1 to {max} {unit}.',
        '有效期只能输入 1 至 {max} 之间的整数（单位：{unit}）。'
    ],
    invalidValidityUnit: ['Choose a validity unit: days, months, or years.', '请选择有效期单位：天、月或年。'],
    invalidPassword: ['Password contains a null character.', '密码不能包含空字符（NUL）。'],
    caExpired: ['CA certificate has expired.', 'CA 证书已过期。'],
    missingCa: ['Missing certificate authority.', '请先生成或导入 CA 证书。'],
    unsupportedAlgorithm: ['Unsupported key algorithm.', '不支持此密钥算法。'],
    caKeyMismatch: ['CA certificate and private key do not match.', 'CA 证书与私钥不匹配。'],
    inconsistentMlKey: ['Inconsistent ML-DSA-65 private key.', 'ML-DSA-65 私钥的两种表示不一致。'],
    invalidMlKey: ['Invalid ML-DSA-65 key.', 'ML-DSA-65 密钥无效。'],
    unsupportedCaAlgorithm: ['Unsupported CA key algorithm.', '不支持此 CA 密钥算法。'],
    caAlgorithmMismatch: ['CA key algorithm mismatch.', 'CA 证书与私钥的算法不匹配。'],
    selectCaCert: ['Select a CA certificate.', '请选择 CA 证书。'],
    selectCaKey: ['Select a CA private key.', '请选择 CA 私钥。'],
    caImportCanceled: ['CA import canceled.', '已取消导入 CA。']
}

export type CertificateErrorCode = keyof typeof messages

interface CertificateErrorParams {
    /** One-based line number for an invalid SAN entry. */
    line?: number
    /** Range for the requested validity unit. */
    max?: number
    unit?: ValidityUnit
}

/**
 * Format a known error, or use a generic message for an unknown code.
 * @param lang Interface locale; defaults to English for unsupported locales.
 */
function messageFor(code: CertificateErrorCode, params: CertificateErrorParams, lang: string): string {
    const index = lang === 'zh-CN' ? 1 : 0
    const text = (Object.hasOwn(messages, code) ? messages[code] : fallback)[index]
    if (code === 'invalidSanLine') {
        return text.replace('{line}', Number.isSafeInteger(params.line) ? String(params.line) : '?')
    }
    if (code === 'invalidValidity' && params.unit && params.max !== undefined) {
        return text.replace('{max}', String(params.max)).replace('{unit}', labels[params.unit][index])
    }
    return text
}

/** A validation error with a stable code and an English message for logs and tests. */
export class CertificateError extends Error {
    declare code: CertificateErrorCode
    declare params: CertificateErrorParams

    constructor(code: CertificateErrorCode, params: CertificateErrorParams = {}) {
        super(messageFor(code, params, 'en'))
        this.name = 'CertificateError'
        this.code = code
        this.params = params
    }
}

/**
 * Describe a user-facing error without exposing native or unexpected error details.
 */
export function describeError(error: unknown, lang = 'en'): string {
    return error instanceof CertificateError
        ? messageFor(error.code, error.params, lang)
        : fallback[lang === 'zh-CN' ? 1 : 0]
}
