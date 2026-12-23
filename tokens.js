const jwt = require('jsonwebtoken')

module.exports = Tokens
Tokens.isOrigin = isOrigin

function isOrigin (value) {
  if (typeof value !== 'string' || value.includes('*')) return false
  try {
    const url = new URL(value)
    return (url.protocol === 'https:' || url.protocol === 'http:') && url.origin === value
  } catch {
    return false
  }
}

function Tokens (opts) {
  if (!(this instanceof Tokens)) return new Tokens(opts)

  this.publicKey = opts.publicKey.toString()
  this.privateKey = opts.privateKey.toString()
  this.expiresIn = opts.expiresIn || '30d'
  if (opts.issueAudience !== undefined && typeof opts.issueAudience !== 'boolean') {
    throw new TypeError('issueAudience must be a boolean')
  }
  this.issueAudience = opts.issueAudience === true

  // Fail at boot, not after consuming a user's one-time credential. The
  // configuration probe has neither an identity nor a session audience.
  try {
    const probe = jwt.sign({}, this.privateKey, {
      algorithm: 'RS256',
      expiresIn: this.expiresIn
    })
    jwt.verify(probe, this.publicKey, { algorithms: ['RS256'] })
  } catch {
    throw new TypeError('Invalid signing configuration: check RSA keys and expiresIn')
  }
}

Tokens.prototype.encode = function (email, audience, authMethod) {
  const payload = { email }
  if (this.issueAudience) {
    if (!authMethod || (audience !== undefined && !isOrigin(audience))) {
      throw new TypeError('Invalid session scope')
    }
    payload.authMethod = authMethod
    if (audience !== undefined) payload.aud = audience
  }
  return jwt.sign(payload, this.privateKey, {
    algorithm: 'RS256',
    expiresIn: this.expiresIn
  })
}

Tokens.prototype.decode = function (token, audience, cb) {
  if (typeof audience === 'function') {
    return jwt.verify(token, this.publicKey, { algorithms: ['RS256'] }, audience)
  }
  if (!isOrigin(audience)) return cb(new TypeError('Invalid audience'))
  jwt.verify(token, this.publicKey, { algorithms: ['RS256'], audience }, (err, data) => {
    if (err) return cb(err)
    if (data.aud !== audience) return cb(new jwt.JsonWebTokenError('Invalid audience'))
    cb(null, data)
  })
}
