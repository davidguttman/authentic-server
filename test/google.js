const assert = require('node:assert/strict')
const { test } = require('node:test')
const { createHash } = require('node:crypto')
const fs = require('node:fs')
const path = require('node:path')
const { OAuth2Client } = require('google-auth-library')
const Google = require('../google')
const Tokens = require('../tokens')
const jwt = require('jsonwebtoken')

const options = {
  googleClientId: 'test-id',
  googleClientSecret: 'test-secret',
  googleRedirectUrl: 'https://auth.example/auth/google/callback',
  privateKey: fs.readFileSync(path.join(__dirname, 'rsa-private.pem')),
  publicKey: fs.readFileSync(path.join(__dirname, 'rsa-public.pem'))
}

function fixture (t, overrides) {
  const exchange = t.mock.method(OAuth2Client.prototype, 'getToken', async () => ({
    tokens: { id_token: 'google-id' }
  }))
  const verify = t.mock.method(OAuth2Client.prototype, 'verifyIdToken', async () => ({
    getPayload: () => ({ email: 'user@example.com', email_verified: true })
  }))
  const encode = t.mock.fn(() => 'authentic-token')
  const google = Google({ ...options, issueAudience: true, ...overrides }, { encode })
  return { ...google, exchange, verify, encode }
}

function request (handler, url, cookie) {
  return new Promise((resolve, reject) => {
    const headers = {}
    const res = {
      setHeader (name, value) { headers[name.toLowerCase()] = value },
      writeHead (code, values) {
        this.status = code
        for (const name in values) this.setHeader(name, values[name])
      },
      end () { resolve({ status: this.status, headers }) }
    }
    Promise.resolve(handler({ url, headers: { cookie } }, res, {}, reject)).catch(reject)
  })
}

async function begin (google, params = { redirectUrl: 'https://new-app.example/login' }) {
  const response = await request(google.auth, '/auth/google?' + new URLSearchParams(params))
  assert.equal(response.status, 302)
  const { headers } = response
  const query = new URL(headers.location).searchParams
  const cookie = headers['set-cookie'].split(';')[0]
  const callbackUrl = '/auth/google/callback?code=code&state=' + query.get('state')
  return { headers, query, cookie, callbackUrl }
}

test('an unchanged server still supports cookie-free Google callbacks and 5.0 claims', async t => {
  const { exchange } = fixture(t)
  const google = Google(options, Tokens(options))
  const params = new URLSearchParams({
    redirectUrl: 'https://app.example/cb#hash',
    redirectParam: 'session.token'
  })
  const response = await request(google.auth, '/auth/google?' + params)
  assert.equal(response.headers['set-cookie'], undefined)
  const state = new URL(response.headers.location).searchParams.get('state')
  const callback = '/auth/google/callback?code=test&state=' + encodeURIComponent(state)
  await assert.rejects(request(google.callback, callback + 'x'), { statusCode: 400 })
  assert.equal(exchange.mock.callCount(), 0)
  const result = await request(google.callback, callback)
  const destination = new URL(result.headers.location)
  assert.equal(destination.hash, '#hash')
  const data = jwt.verify(destination.searchParams.get('session.token'), options.publicKey, { algorithms: ['RS256'] })
  assert.deepEqual(Object.keys(data).sort(), ['email', 'exp', 'iat'])
  assert.equal(data.exp - data.iat, 30 * 86400)
})

test('cookie-free login supports legacy native and relative callbacks without an audience', async t => {
  fixture(t)
  const google = Google(options, Tokens(options))
  for (const redirectUrl of ['myapp://login/callback', 'com.example.app:/login', '/callback', './cb']) {
    const params = new URLSearchParams({ redirectUrl })
    const response = await request(google.auth, '/auth/google?' + params)
    const state = new URL(response.headers.location).searchParams.get('state')
    const result = await request(google.callback, '/auth/google/callback?code=test&state=' + state)
    const url = new URL(result.headers.location, options.googleRedirectUrl)
    const data = jwt.verify(url.searchParams.get('jwt'), options.publicKey, { algorithms: ['RS256'] })
    assert.equal(data.aud, undefined)
    url.search = ''
    assert.equal(url.href, new URL(redirectUrl, options.googleRedirectUrl).href)
  }
  for (const redirectUrl of ['javascript:alert(1)', 'data:text/html,x', 'file:///etc/', '//other.example']) {
    const params = new URLSearchParams({ redirectUrl })
    await assert.rejects(request(google.auth, '/auth/google?' + params), { statusCode: 400 })
  }
})

test('only the canonical redirect origin is the audience; preserve query and popup fragment', async t => {
  const google = fixture(t)
  const { headers, query, cookie, callbackUrl } = await begin(google, {
    redirectUrl: 'https://NEW-App.example:8443/oauth?keep=here#attempt=abc',
    redirectParam: 'app_token',
    aud: 'https://other.example'
  })
  assert.match(headers['set-cookie'], /^__Host-/)
  for (const attr of ['Secure', 'HttpOnly', 'Path=/', 'SameSite=Lax', 'Max-Age=300']) {
    assert.ok(headers['set-cookie'].split('; ').includes(attr))
  }
  assert.match(query.get('state'), /^[\w-]{43}$/)
  assert.equal(query.get('redirect_uri'), options.googleRedirectUrl)
  assert.equal(query.get('code_challenge_method'), 'S256')
  const result = await request(google.callback, callbackUrl + '&redirectUrl=https://other.example', 'a=b; ' + cookie)
  const [{ codeVerifier, code }] = google.exchange.mock.calls[0].arguments
  assert.equal(code, 'code')
  assert.equal(createHash('sha256').update(codeVerifier).digest('base64url'), query.get('code_challenge'))
  assert.deepEqual(google.verify.mock.calls[0].arguments, [{ idToken: 'google-id', audience: 'test-id' }])
  assert.deepEqual(google.encode.mock.calls[0].arguments, ['user@example.com', 'https://new-app.example:8443', 'google'])
  assert.equal(result.status, 302)
  assert.equal(result.headers.location, 'https://new-app.example:8443/oauth?keep=here&app_token=authentic-token#attempt=abc')
  assert.match(result.headers['set-cookie'], /Max-Age=0/)
  assert.equal(result.headers['cache-control'], 'no-store')
  assert.equal(result.headers['referrer-policy'], 'no-referrer')
})

test('permissionless HTTPS origin with default port and default parameter', async t => {
  const google = fixture(t)
  const { callbackUrl, cookie } = await begin(google, { redirectUrl: 'https://unregistered.example:443/' })
  const result = await request(google.callback, callbackUrl, cookie)
  assert.equal(result.headers.location, 'https://unregistered.example/?jwt=authentic-token')
  assert.equal(google.encode.mock.calls[0].arguments[1], 'https://unregistered.example')
})

test('HTTPS issuer can sign in a local frontend without granting production audience', async t => {
  fixture(t)
  const tokens = Tokens({ ...options, issueAudience: true })
  const google = Google({ ...options, issueAudience: true }, tokens)
  for (const origin of ['http://localhost:5173', 'http://127.0.0.1:3000', 'http://[::1]:5000']) {
    const { callbackUrl, cookie, headers } = await begin(google, {
      redirectUrl: origin + '/cb', aud: 'https://app.example'
    })
    assert.match(headers['set-cookie'], /^__Host-.*; Secure;/)
    const result = await request(google.callback, callbackUrl, cookie)
    const destination = new URL(result.headers.location)
    assert.equal(destination.origin, origin)
    const token = destination.searchParams.get('jwt')
    const trusted = { algorithms: ['RS256'], audience: ['https://app.example', origin] }
    const data = jwt.verify(token, options.publicKey, trusted)
    assert.equal(data.aud, origin)
    assert.equal(data.authMethod, 'google')
    assert.equal(data.exp - data.iat, 30 * 86400)
    assert.throws(() => jwt.verify(token, options.publicKey, {
      algorithms: ['RS256'], audience: 'https://app.example'
    }), /audience/)
  }
})

test('HTTP localhost development keeps the scheme and port of the app, not the issuer', async t => {
  const google = fixture(t, { googleRedirectUrl: 'http://localhost:1337/auth/google/callback' })
  const { callbackUrl, cookie, headers } = await begin(google, { redirectUrl: 'http://127.0.0.1:3000/cb' })
  assert.doesNotMatch(headers['set-cookie'], /__Host-|; Secure/)
  const result = await request(google.callback, callbackUrl, cookie)
  assert.equal(result.headers.location, 'http://127.0.0.1:3000/cb?jwt=authentic-token')
  assert.equal(google.encode.mock.calls[0].arguments[1], 'http://127.0.0.1:3000')
})

test('reject unsafe and ambiguous redirect requests', async t => {
  const google = fixture(t)
  for (const redirectUrl of [
    '', 'relative', '//app.example', 'javascript:alert(1)', 'http://app.example/cb',
    'http://localhost.example/cb', 'http://127.0.0.1.example/cb', 'http://[::2]/',
    'https:/missing-slash', 'https:///bad', 'https://trusted.example@other.example',
    'https://app.example\\@other.example', 'https://app.example\n.test',
    'https://@app.example/', 'https://%61pp.example/', 'https://app.example/x\0',
    'https://app.example/?jwt=placeholder', 'https://app.example/' + 'x'.repeat(4096)
  ]) {
    const query = new URLSearchParams({ redirectUrl })
    await assert.rejects(request(google.auth, '/auth/google?' + query), { statusCode: 400 })
  }
  for (const suffix of [
    '&redirectUrl=https://other.example', '&redirectParam=a&redirectParam=b',
    '&redirectParam=', '&redirectParam=__proto__', '&redirectParam=a%26b'
  ]) {
    await assert.rejects(request(google.auth, '/auth/google?redirectUrl=https://app.example' + suffix), { statusCode: 400 })
  }
})

test('reject invalid browser state or code before contacting Google', async t => {
  const google = fixture(t)
  const { callbackUrl, cookie } = await begin(google)
  const other = await begin(google)
  const changed = cookie.replace(/\.(.)/, (_, c) => c === 'a' ? '.b' : '.a')
  for (const [url, sent] of [
    [callbackUrl], [callbackUrl, other.cookie], [callbackUrl, changed],
    [callbackUrl, cookie + '; ' + cookie], [callbackUrl + '&code=code', cookie],
    [callbackUrl + '&state=extra', cookie], [callbackUrl + 'x', cookie],
    ['/auth/google/callback?code=code&state=%7Bbad', cookie],
    ['/auth/google/callback?code=code', cookie], ['/auth/google/callback?state=bad', cookie]
  ]) {
    await assert.rejects(request(google.callback, url, sent), { statusCode: 400 })
  }
  const expired = Date.now() + 300001
  t.mock.method(Date, 'now', () => expired)
  await assert.rejects(request(google.callback, callbackUrl, cookie), { statusCode: 400 })
  assert.equal(google.exchange.mock.callCount(), 0)
})

test('provider errors or unverified identities are sanitized and never issue sessions', async t => {
  const google = fixture(t)
  const fail = async () => { throw new Error('upstream secret') }
  for (const setup of [
    () => google.exchange.mock.mockImplementationOnce(fail),
    () => google.exchange.mock.mockImplementationOnce(async () => ({ tokens: {} })),
    () => google.verify.mock.mockImplementationOnce(fail),
    () => google.verify.mock.mockImplementationOnce(async () => ({ getPayload: () => ({ email: 'user@example.com', email_verified: 'true' }) })),
    () => google.verify.mock.mockImplementationOnce(async () => ({ getPayload: () => ({ email_verified: true }) }))
  ]) {
    setup()
    const { callbackUrl, cookie } = await begin(google)
    await assert.rejects(request(google.callback, callbackUrl, cookie), {
      statusCode: 400,
      message: 'Google sign-in failed'
    })
  }
  assert.equal(google.encode.mock.callCount(), 0)
})
