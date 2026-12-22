# Self-Signing Certificate Tool

[English](README.md) | 简体中文

在线使用: https://bddjr.github.io/self-signing-certificate-tool/

在浏览器内生成自签名根证书（CA），再用它签发 HTTPS 服务器证书。密钥生成、签名和导出均在本机完成，无需上传证书、密码或私钥。适用于本地开发和私有测试环境。

点击「下载 HTML」保存独立网页文件 `ssct.html`，双击即可在浏览器中离线使用。

## 使用

右上角可以选择跟随浏览器、简体中文或 English。界面会记住所选语言，切换时不影响已填写的内容或生成的证书。

1. 新建 CA，或导入已有的 CA 证书及匹配的未加密私钥。证书和私钥都支持 PEM 与 DER 格式，可以直接拖入各自的文件选择框，也可以点击选择。新建模式下，也可直接生成服务器证书，工具会先创建 CA。
2. 在服务器证书的证书使用者可选名称（SAN）中填写实际访问地址，每行一个域名或 IP。例如本地开发可分别填写 `localhost`、`127.0.0.1` 和 `::1`。也支持 `*.example.test` 这样的通配符。
3. 下载 `server.crt` 和 `server.key` 供服务器使用，或导出包含两者的 `server.p12`。需要复用 CA 时，请在关闭页面前备份 `ca.crt` 和 `ca.key`。下载前可分别修改文件名。Windows 用户可在表单下方找到使用当前文件名的 PowerShell 解锁命令。

新页面会随机生成一份 P12 密码。下载前可用眼睛图标查看并记录，也可自行修改或清空。密码只保护 `.p12` 文件。妥善保管未加密的 `.key` 文件，尤其是 `ca.key`，持有它的人可以用此 CA 签发新证书。

导入时会检查 CA 基本约束、有效期、签发用途和私钥是否匹配。完整信任链仍由客户端验证。客户端只应信任你自己核验过的 `ca.crt`。新签发的服务器证书到期时间不会晚于 CA。

## 兼容性

- CA 和服务器密钥默认使用 **ECDSA P-384**，不再生成或导入 P-224、P-256 密钥。Web Crypto 支持 **P-521**，但 Chrome 和 Edge 可能在 TLS 1.3 握手时拒绝使用 P-521 密钥的服务器证书。浏览器 HTTPS 建议使用 P-384。
- **ML-DSA-65** 为实验选项。密钥生成、导入和签名优先使用原生 Web Crypto，不支持时才使用随页面附带的本地实现。请先确认服务器、客户端及证书导入工具均支持此算法。
- PKCS#12 导出采用 PBES2、PBKDF2-HMAC-SHA256 和 AES-256-CBC，并用 HMAC-SHA256 校验完整性。[部分旧版 Windows](https://learn.microsoft.com/en-us/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/cannot-import-aes256-sha256-encrypted-pfx-certificate) 可能无法导入并误报密码错误。此时可在支持 PEM 的应用中使用单独的证书和私钥。

## 证书有效期

[CA/B Forum 公开信任 TLS 规则 §6.3.2](https://cabforum.org/working-groups/server/baseline-requirements/requirements/#632-certificate-operational-periods-and-key-pair-usage-periods) 对新签发的服务器证书按签发日期设上限：2026 年 3 月 15 日起 200 天，2027 年 3 月 15 日起 100 天，2029 年 3 月 15 日起 47 天。Chrome 根据验证选中的根是否属于 Chrome 根证书库来应用这项检查。

本工具生成的是私有 CA，默认不受信任。设备明确将该 CA 配置为本地信任根后，公开信任的时长上限不适用。Safari 等使用 Apple 信任验证的平台对普通私有 CA 签发的 TLS 服务器证书通常仍限制为 **825 天**，这一上限不限制私有根证书本身。本工具的 CA 证书默认为 10 年，服务器证书默认为 397 天。

CA 和服务器证书均可按整数天（1 至 36,500）、月（1 至 1,199）或年（1 至 99）设置有效期。按天以 24 小时为一天；按月和按年采用 UTC 日历。1 月 31 日加一个月为 2 月 28 日或 29 日，闰年的 2 月 29 日加一年遇到平年时为 2 月 28 日。服务器证书不会晚于 CA 到期，且并非每个客户端都会接受长期证书。

## 从源码构建

使用 Node.js 22.13+ 或 24，并安装 pnpm 11。持续集成使用 Node.js 24 和 pnpm 11。

```sh
git clone https://github.com/bddjr/self-signing-certificate-tool
cd self-signing-certificate-tool
pnpm install --frozen-lockfile
pnpm test
pnpm build
```

也可以使用 npm，依次运行 `npm install`、`npm test` 和 `npm run build`。

`src/` 中的 TypeScript 源码会在打包前严格检查类型。需要单独检查时，运行 `pnpm typecheck` 或 `npm run typecheck`。

构建会把 HTML、CSS、JavaScript、图标和许可合并到 `dist/index.html`，可以单独移动或打开该文件。网页部署请使用 HTTPS 或 `localhost`，以便浏览器提供 Web Crypto。旧入口 `public/ssct.html` 会原样复制到 `dist/ssct.html`，访问时跳转到 `index.html`。

构建会显示每个输出文件的大小。许可证已内嵌在 HTML 中，`dist/` 不再单独生成许可证文件。整个目录的未压缩大小达到 100,000 字节时，构建失败。
