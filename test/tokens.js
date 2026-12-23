const assert = require('node:assert/strict')
const { test } = require('node:test')
const fs = require('node:fs')
const path = require('node:path')
const jwt = require('jsonwebtoken')
const Tokens = require('../tokens')

const keys = {
  privateKey: fs.readFileSync(path.join(__dirname, 'rsa-private.pem')),
  publicKey: fs.readFileSync(path.join(__dirname, 'rsa-public.pem'))
}
const email = 'test@example.com'
const app = 'https://app.example'

function verify (token) {
  return jwt.verify(token, keys.publicKey, { algorithms: ['RS256'] })
}

test('an unchanged server configuration keeps the 5.0 token format and lifetime', () => {
  const tokens = Tokens(keys)
  for (const audience of [undefined, app]) {
    const data = verify(tokens.encode(email, audience, 'password'))
    assert.deepEqual(Object.keys(data).sort(), ['email', 'exp', 'iat'])
    assert.equal(data.email, email)
    assert.equal(data.exp - data.iat, 30 * 86400)
  }
  const configured = Tokens({ ...keys, issueAudience: false, expiresIn: '2 days' })
  const data = verify(configured.encode(email, app, 'google'))
  assert.equal(data.exp - data.iat, 2 * 86400)
  assert.equal(data.aud, undefined)
})

test('fractional expiration in seconds keeps the configured lifetime', () => {
  const tokens = Tokens({ ...keys, expiresIn: 60.5 })
  const data = verify(tokens.encode(email))
  assert.equal(data.exp - data.iat, 60.5)
})

test('opted-in sessions identify one origin when available, never invent one', () => {
  const tokens = Tokens({ ...keys, issueAudience: true })
  for (const audience of [app, 'http://localhost:4200', undefined]) {
    const data = verify(tokens.encode(email, audience, 'password'))
    assert.equal(data.authMethod, 'password')
    assert.equal(data.aud, audience)
    assert.equal(data.exp - data.iat, 30 * 86400)
  }
  for (const invalid of [null, '', 'null', [app], app + '/login', '*']) {
    assert.throws(() => tokens.encode(email, invalid, 'password'), /scope/)
  }
  assert.throws(() => Tokens({ ...keys, issueAudience: 'true' }), /issueAudience/)
})
