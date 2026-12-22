/** @file Static translations for text, tooltips and accessibility labels in the page markup. */

/**
 * Labels referenced by the HTML's data-i18n attributes, in English and Simplified Chinese order.
 */
export const labels: Record<string, [string, string]> = {
    appTitle: ['Self-Signing Certificate Tool', '自签名证书工具'],
    tools: ['Tools', '工具栏'],
    colorTheme: ['Color theme', '颜色主题'],
    themeSystem: ['Follow system theme', '跟随系统主题'],
    themeLight: ['Light theme', '浅色主题'],
    themeDark: ['Dark theme', '深色主题'],
    language: ['Language', '界面语言'],
    localGeneration: ['Generated locally, no network used', '本地生成，不经过网络'],
    downloadHtml: ['Download HTML', '下载 HTML'],
    certificateAuthority: ['Certificate authority', '证书颁发机构'],
    serverCertificate: ['Server certificate', '服务器证书'],
    caSource: ['CA source', 'CA 来源'],
    generate: ['Generate', '生成'],
    import: ['Import', '导入'],
    commonName: ['Common name', '通用名称'],
    validity: ['Validity', '有效期'],
    validityUnit: ['Validity unit', '有效期单位'],
    days: ['days', '天'],
    months: ['months', '月'],
    years: ['years', '年'],
    keyAlgorithm: ['Key algorithm', '密钥算法'],
    p384: ['P-384 (recommended)', 'P-384（推荐）'],
    mldsa65: ['ML-DSA-65 (experimental)', 'ML-DSA-65（实验性）'],
    caCertificate: ['CA certificate', 'CA 证书'],
    caPrivateKey: ['CA private key', 'CA 私钥'],
    dropCert: ['Drop certificate here or', '将证书拖到此处，或'],
    dropKey: ['Drop private key here or', '将私钥拖到此处，或'],
    chooseFile: ['choose file', '选择文件'],
    caFiles: ['CA files', 'CA 文件'],
    serverFiles: ['Server files', '服务器文件'],
    subjectAltNames: ['Subject alternative names', '证书使用者可选名称'],
    p12Password: ['PKCS#12 password', 'PKCS#12 密码'],
    optional: ['optional', '选填'],
    randomPassword: ['Generate random password', '生成随机密码'],
    issueCertificate: ['Issue certificate', '签发证书'],
    windowsUnblock: ['Windows file unblocking', '解除 Windows 下载文件锁定'],
    windowsUnblockHint: [
        'If Windows blocks files you download after opening the local HTML, run this command in PowerShell from the download folder. Include only the files you downloaded.',
        '如果双击打开本地 HTML 后遇到下载文件被锁定的问题，请在下载目录中使用 PowerShell 运行以下命令，只保留已下载的文件名。'
    ],
    cancel: ['Cancel', '取消'],
    continue: ['Continue', '继续'],
}
