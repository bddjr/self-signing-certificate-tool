import assert from 'node:assert/strict'
import test from 'node:test'
import { resolveLanguage } from '../src/i18n.ts'

test('explicit language takes priority over browser preferences', () => {
    assert.equal(resolveLanguage('en', ['zh-CN']), 'en')
    assert.equal(resolveLanguage('zh-CN', ['en-US']), 'zh-CN')
})

test('automatic selection uses the first supported browser language', () => {
    assert.equal(resolveLanguage('auto', ['ja-JP', 'zh-HK', 'en-AU']), 'zh-CN')
    assert.equal(resolveLanguage('auto', ['fr-CA', 'en-CA', 'zh-TW']), 'en')
})

test('automatic selection accepts bare and mixed-case language tags', () => {
    assert.equal(resolveLanguage('auto', ['zh']), 'zh-CN')
    assert.equal(resolveLanguage('auto', ['en', 'zh-CN']), 'en')
    assert.equal(resolveLanguage('auto', ['ZH-hant-HK']), 'zh-CN')
    assert.equal(resolveLanguage('auto', ['EN-gb', 'zh-CN']), 'en')
})

test('an unsupported preference follows browser languages', () => {
    assert.equal(resolveLanguage('fr', ['ar', 'zh']), 'zh-CN')
    assert.equal(resolveLanguage('', ['en-US', 'zh']), 'en')
})

test('unsupported and prefix-only browser language matches fall back to English', () => {
    assert.equal(resolveLanguage('auto', []), 'en')
    assert.equal(resolveLanguage('auto', ['ja-JP', 'zhx']), 'en')
    assert.equal(resolveLanguage('auto', ['eng', 'zh']), 'zh-CN')
    assert.equal(resolveLanguage('invalid', ['fr-CA']), 'en')
})
