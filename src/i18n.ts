/** @file Resolve interface language preferences and format localized UI messages. */
import { labels } from './labels.ts'

export type Locale = 'en' | 'zh-CN'
export type MessageValues = Record<string, string>

/** English and Simplified Chinese runtime messages. */
const messages: Record<string, [string, string]> = {
    followBrowser: ['Follow browser ({language})', '跟随浏览器（{language}）'],
    english: ['English', '英语'],
    chinese: ['Chinese', '中文'],
    generateCa: ['Generate CA', '生成 CA'],
    validateCa: ['Validate CA', '验证 CA'],
    generatingCa: ['Generating CA…', '正在生成 CA…'],
    checkingFiles: ['Checking files…', '正在检查文件…'],
    signing: ['Signing and preparing PKCS#12…', '正在签发证书并打包 PKCS#12…'],
    expires: ['{curve} · Expires {date}', '{curve} · {date} 到期'],
    limitedByCa: ['{curve} · Limited by CA: {date}', '{curve} · 有效期受 CA 限制：{date}'],
    checkCa: ['Check the certificate authority.', '请检查 CA 证书和私钥。'],
    caWarningTitle: ['Use {curve} for the CA?', '确定为 CA 使用 {curve}？'],
    serverWarningTitle: ['Use {curve} for the server?', '确定为服务器证书使用 {curve}？'],
    caP521Warning: [
        'Some clients may not validate certificates signed by a P-521 CA. P-384 is recommended for browser HTTPS.',
        '部分客户端可能无法验证 P-521 CA 签发的证书。用于浏览器 HTTPS 时，建议选择 P-384。'
    ],
    serverP521Warning: [
        'Chrome and Edge may reject P-521 server certificates during TLS 1.3. Use P-384 for browser HTTPS.',
        'Chrome 和 Edge 可能在 TLS 1.3 握手时拒绝 P-521 服务器证书。用于浏览器 HTTPS 时，请选择 P-384。'
    ],
    mlWarning: [
        'This experimental signature algorithm requires compatible clients, servers and certificate import tools.',
        '此签名算法仍属实验选项，需要客户端、服务器和证书导入工具都支持。'
    ],
    oneFile: ['Drop one file at a time.', '请一次只拖入一个文件。'],
    copyFile: ['Copy {name}', '复制 {name}'],
    downloadFile: ['Download {name}', '下载 {name}'],
    outputFilename: ['Filename for {name}', '{name} 的文件名'],
    invalidFilename: ['Enter a valid filename without a directory path.', '请输入有效的文件名，不要包含目录路径。'],
    duplicateFilename: ['Use a different filename for each export.', '请为每个导出文件使用不同的文件名。'],
    copied: ['Copied {name}', '已复制 {name}'],
    clipboardUnavailable: ['Clipboard unavailable. Download the file instead.', '无法访问剪贴板，请下载文件。'],
    showPassword: ['Show password', '显示密码'],
    hidePassword: ['Hide password', '隐藏密码'],
    noWebCrypto: [
        'Web Crypto is unavailable. Open this page locally, on localhost or over HTTPS.',
        'Web Crypto 不可用。请直接打开本地文件，或使用 localhost 或 HTTPS 访问。'
    ]
}

/**
 * Resolve a manual choice or use the first supported language in browser preference order.
 * @param preference Stored locale or the `auto` setting.
 * @param languages Browser language tags, most preferred first.
 * @returns The supported locale, falling back to English.
 */
export function resolveLanguage(preference: string, languages: readonly string[] = []): Locale {
    if (preference === 'en' || preference === 'zh-CN') return preference
    for (const language of languages) {
        if (/^zh(?:-|$)/i.test(language)) return 'zh-CN'
        if (/^en(?:-|$)/i.test(language)) return 'en'
    }
    return 'en'
}

/**
 * Translate a known message key and replace named placeholders when values are provided.
 * @param key Key in the static labels or runtime messages.
 * @param values Text values keyed by placeholder name.
 */
export function text(language: Locale, key: string, values?: MessageValues): string {
    const message = (labels[key] ?? messages[key])[language === 'zh-CN' ? 1 : 0]
    return values ? message.replace(/\{(\w+)\}/g, (_, field) => values[field]) : message
}
