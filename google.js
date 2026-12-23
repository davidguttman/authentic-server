const crypto = require('node:crypto')
const { OAuth2Client } = require('google-auth-library')

const COOKIE = '__Host-authentic-google'
const COOKIE_FLAGS = 'Path=/; Secure; HttpOnly; SameSite=Lax'
const TTL = 300

module.exports = function Google (opts, tokens) {
  const { googleClientId, googleClientSecret, googleRedirectUrl } = opts
  const client = new OAuth2Client(googleClientId, googleClientSecret, googleRedirectUrl)

  // This signature is deliberately not a JWT. Bind it to this OAuth client
  // and callback even when another deployment shares the session signing key.
  function signingInput (payload) {
    return Buffer.from(JSON.stringify(['authentic.google.v1', googleClientId, googleRedirectUrl, payload]))
  }

  function pack (data) {
    const payload = Buffer.from(JSON.stringify(data)).toString('base64url')
    const signature = crypto.sign('sha256', signingInput(payload), opts.privateKey)
    return payload + '.' + signature.toString('base64url')
  }

  function unpack (header) {
    const matches = header.split(';').map(s => s.trim()).filter(s => s.startsWith(COOKIE + '='))
    if (matches.length !== 1) return
    const value = matches[0].slice(COOKIE.length + 1)
    const parts = /^([\w-]+)\.([\w-]+)$/.exec(value)
    if (!parts) return
    const [, payload, encoded] = parts
    const signature = Buffer.from(encoded, 'base64url')
    if (signature.toString('base64url') !== encoded ||
      !crypto.verify('sha256', signingInput(payload), opts.publicKey, signature)) return
    return JSON.parse(Buffer.from(payload, 'base64url').toString())
  }

  async function auth (req, res, _, cb) {
    let redirect
    try {
      redirect = parseRedirect(new URL(req.url, googleRedirectUrl).searchParams)
    } catch {}
    if (!redirect) return cb(badRequest('Invalid Google redirect'))

    try {
      const state = crypto.randomBytes(32).toString('base64url')
      const { codeVerifier, codeChallenge } = await client.generateCodeVerifierAsync()
      const value = pack({ ...redirect, state, codeVerifier, expires: Date.now() + TTL * 1000 })
      const cookie = COOKIE + '=' + value + '; Max-Age=' + TTL + '; ' + COOKIE_FLAGS
      if (cookie.length > 4096) return cb(badRequest('Invalid Google redirect'))

      const location = client.generateAuthUrl({
        prompt: 'select_account',
        scope: ['openid', 'email'],
        code_challenge_method: 'S256',
        code_challenge: codeChallenge,
        state
      })
      res.setHeader('Set-Cookie', cookie)
      redirectTo(res, location)
    } catch {
      cb(badRequest('Google sign-in failed'))
    }
  }

  async function callback (req, res, _, cb) {
    let flow, code
    try {
      const query = new URL(req.url, googleRedirectUrl).searchParams
      code = single(query, 'code')
      if (!code || query.has('error')) return cb(badRequest('code is required'))
      flow = unpack(req.headers.cookie || '')
      if (!flow || flow.state !== single(query, 'state') || flow.expires <= Date.now()) {
        return cb(badRequest('Invalid Google state'))
      }
    } catch {
      return cb(badRequest('Invalid Google state'))
    }

    // Consume the browser transaction even if the provider rejects the code.
    res.setHeader('Set-Cookie', COOKIE + '=; Max-Age=0; ' + COOKIE_FLAGS)
    try {
      const { tokens: provider } = await client.getToken({ code, codeVerifier: flow.codeVerifier })
      if (!provider.id_token) throw new Error()
      const ticket = await client.verifyIdToken({ idToken: provider.id_token, audience: googleClientId })
      const { email, email_verified: verified } = ticket.getPayload()
      if (verified !== true || typeof email !== 'string' || !email.trim()) throw new Error()

      // One parsed URL controls both the credential's audience and its delivery.
      const destination = new URL(flow.redirectUrl)
      destination.searchParams.append(flow.redirectParam, tokens.encode(email, destination.origin, 'google'))
      redirectTo(res, destination.href)
    } catch {
      // Upstream errors can contain authorization codes and other secrets.
      cb(badRequest('Google sign-in failed'))
    }
  }

  return { auth, callback }
}

function single (query, key) {
  const values = query.getAll(key)
  if (values.length === 1) return values[0]
}

function parseRedirect (query) {
  const url = single(query, 'redirectUrl')
  const param = query.has('redirectParam') ? single(query, 'redirectParam') : 'jwt'
  // Reject ambiguous input before WHATWG URL can normalize it (e.g. an
  // empty userinfo prefix, escaped hostname, backslash, or extra slash).
  if (!url || !/^https:\/\/[^/?#@%]+(?:[/?#]|$)/i.test(url) || /[\s\\\p{Cc}]/u.test(url)) return
  if (!param || !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(param)) return
  const destination = new URL(url)
  if (destination.username || destination.password || destination.searchParams.has(param)) return
  return { redirectUrl: destination.href, redirectParam: param }
}

function redirectTo (res, location) {
  res.writeHead(302, {
    Location: location,
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer'
  })
  res.end()
}

function badRequest (message) {
  return Object.assign(new Error(message), { statusCode: 400 })
}
