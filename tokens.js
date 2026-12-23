const jwt = require('jsonwebtoken')

module.exports = Tokens
Tokens.isOrigin = isOrigin

function isOrigin (value) {
  if (typeof value !== 'string' || value.includes('*')) return false
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && url.origin === value
  } catch {
    return false
  }
}

function Tokens (opts) {
  if (!(this instanceof Tokens)) return new Tokens(opts)

  this.publicKey = opts.publicKey.toString()
  this.privateKey = opts.privateKey.toString()
  this.expiresIn = opts.expiresIn ?? '30d'

  // Fail at boot, not after consuming a user's one-time credential. The
  // configuration probe has neither an identity nor a session audience.
  try {
    const probe = jwt.sign({}, this.privateKey, {
      algorithm: 'RS256',
      expiresIn: this.expiresIn
    })
    jwt.verify(probe, this.publicKey, { algorithms: ['RS256'] })
  } catch {
    throw new TypeError('Invalid signing configuration: check RSA keys (2048+ bits) and expiresIn')
  }
}

Tokens.prototype.encode = function (email, audience, authMethod) {
  if (!isOrigin(audience) || !authMethod) throw new TypeError('Invalid session scope')
  return jwt.sign({ email, authMethod }, this.privateKey, {
    algorithm: 'RS256',
    audience,
    expiresIn: this.expiresIn
  })
}

Tokens.prototype.decode = function (token, audience, cb) {
  if (!isOrigin(audience)) return cb(new TypeError('Invalid audience'))
  jwt.verify(token, this.publicKey, { algorithms: ['RS256'], audience }, (err, data) => {
    if (err) return cb(err)
    if (data.aud !== audience) return cb(new jwt.JsonWebTokenError('Invalid audience'))
    cb(null, data)
  })
}
