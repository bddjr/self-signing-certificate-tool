import assert from 'node:assert/strict'
import test from 'node:test'
import { outputFilename, unblockCommand } from '../src/filenames.ts'

test('an empty export name restores the default, while spaces and Unicode are allowed', () => {
    assert.equal(outputFilename('  ', 'ca.crt'), 'ca.crt')
    assert.equal(outputFilename('  \u672c\u5730 CA.crt  ', 'ca.crt'), '\u672c\u5730 CA.crt')
    assert.equal(outputFilename('my-root.cer', 'ca.crt'), 'my-root.cer')
})

test('export names reject paths, control characters, and reserved Windows filenames', () => {
    for (const invalid of ['../ca.crt', 'folder\\ca.crt', 'C:ca.crt', 'bad?.crt', 'bad\u0000.crt', 'CA.', 'NUL.crt', 'com\u00b2.key']) {
        assert.equal(outputFilename(invalid, 'ca.crt'), undefined, invalid)
    }
})

test('PowerShell filenames are quoted as literal paths', () => {
    assert.equal(unblockCommand([]), '')
    assert.equal(
        unblockCommand(['Root [QA].crt', "O'Brien $site.key", 'client\u2019s.p12', "a'; other-command; '.crt"]),
        "Unblock-File -LiteralPath 'Root [QA].crt', 'O''Brien $site.key', 'client\u2019\u2019s.p12', 'a''; other-command; ''.crt'"
    )
})
