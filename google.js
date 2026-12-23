const crypto = require('node:crypto')
const { OAuth2Client } = require('google-auth-library')

const TTL = 300

module.exports = function Google (opts, tokens) {
  const { googleClientId, googleClientSecret, googleRedirectUrl } = opts
  const client = new OAuth2Client(googleClientId, googleClientSecret, googleRedirectUrl)
  const scoped = opts.issueAudience === true
  const local = isLocalHttp(new URL(googleRedirectUrl))
  const cookieName = local ? 'authentic-google-local' : '__Host-authentic-google'
  const flags = 'Path=/; ' + (local ? '' : 'Secure; ') + 'HttpOnly; SameSite=Lax'

  // This signature is deliberately not a JWT. Bind it to this OAuth client
  // and callback even when another deployment shares the session signing key.
  function signingInput (payload) {
    return Buffer.from(JSON.stringify(['authentic.google.v1', googleClientId, googleRedirectUrl, scoped, payload]))
  }

  function pack (data) {
    const payload = Buffer.from(JSON.stringify(data)).toString('base64url')
    const signature = crypto.sign('sha256', signingInput(payload), opts.privateKey)
    return payload + '.' + signature.toString('base64url')
  }

  function readCookie (header) {
    const matches = header.split(';').map(s => s.trim()).filter(s => s.startsWith(cookieName + '='))
    if (matches.length !== 1) return
    return matches[0].slice(cookieName.length + 1)
  }

  function unpack (value) {
    if (!value) return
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
      redirect = parseRedirect(new URL(req.url, googleRedirectUrl).searchParams, scoped, googleRedirectUrl)
    } catch {}
    if (!redirect) return cb(badRequest('Invalid Google redirect'))

    try {
      const flow = {
        ...redirect,
        state: crypto.randomBytes(32).toString('base64url'),
        expires: Date.now() + TTL * 1000
      }
      const params = { prompt: 'select_account', scope: ['openid', 'email'] }
      if (!scoped) {
        // Preserve 5.x cookie-free callbacks (including issuer aliases). Sign
        // the destination without ever putting a PKCE verifier in the URL.
        return redirectTo(res, client.generateAuthUrl({ ...params, state: pack(flow) }))
      }
      const { codeVerifier, codeChallenge } = await client.generateCodeVerifierAsync()
      const value = pack({ ...flow, codeVerifier })
      const cookie = cookieName + '=' + value + '; Max-Age=' + TTL + '; ' + flags
      if (cookie.length > 4096) return cb(badRequest('Invalid Google redirect'))

      const location = client.generateAuthUrl({
        ...params,
        code_challenge_method: 'S256',
        code_challenge: codeChallenge,
        state: flow.state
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
      const state = single(query, 'state')
      flow = unpack(scoped ? readCookie(req.headers.cookie || '') : state)
      if (!flow || (scoped && flow.state !== state) || flow.expires <= Date.now()) {
        return cb(badRequest('Invalid Google state'))
      }
    } catch {
      return cb(badRequest('Invalid Google state'))
    }

    // Consume the browser transaction even if the provider rejects the code.
    if (scoped) res.setHeader('Set-Cookie', cookieName + '=; Max-Age=0; ' + flags)
    try {
      const { tokens: provider } = await client.getToken({ code, codeVerifier: flow.codeVerifier })
      if (!provider.id_token) throw new Error()
      const ticket = await client.verifyIdToken({ idToken: provider.id_token, audience: googleClientId })
      const { email, email_verified: verified } = ticket.getPayload()
      if (verified !== true || typeof email !== 'string' || !email.trim()) throw new Error()

      // One parsed URL controls both the credential's audience and its delivery.
      const destination = new URL(flow.redirectUrl)
      destination.searchParams.set(flow.redirectParam, tokens.encode(email, destination.origin, 'google'))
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

function isLocalHttp (url) {
  return url.protocol === 'http:' &&
    (url.hostname === 'localhost' || url.hostname === '[::1]' || /^127\.\d+\.\d+\.\d+$/.test(url.hostname))
}

function parseRedirect (query, scoped, callback) {
  const url = single(query, 'redirectUrl')
  const param = query.has('redirectParam') ? single(query, 'redirectParam') : 'jwt'
  if (!url || /[\s\\\p{Cc}]/u.test(url) || url.startsWith('//')) return
  if (!param || (scoped && !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(param))) return
  const destination = new URL(url, callback)
  const web = /^https?:\/\/[^/?#@%]+(?:[/?#]|$)/i.test(url)
  if (!web) {
    // Only the cookie-free 5.x flow supports relative and native callbacks.
    // Resolve relatives against the configured callback, not the Host header.
    if (scoped || /^https?:/i.test(url)) return
    if (/^[a-z][\w+.-]*:/i.test(url) &&
      (!/^[a-z][\w+.-]*:\//i.test(url) || /^(?:file|javascript|data|vbscript|blob):/i.test(url))) return
  }
  if (scoped && destination.protocol !== 'https:' && !isLocalHttp(destination)) return
  if (destination.username || destination.password || (scoped && destination.searchParams.has(param))) return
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
