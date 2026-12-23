const jsonBody = require('body/json')
const Google = require('./google')

const Tokens = require('./tokens')
const Users = require('./users')
const Expiry = require('./expiry')

const clientErrors = {
  'User Exists': 400,
  'ConfirmUrl Not Provided': 400,
  'ChangeUrl Not Provided': 400,
  'Invalid Email': 400,
  'Invalid Password': 400,
  'User Not Confirmed': 401,
  'Token Mismatch': 401,
  'Already Confirmed': 400,
  'Password Mismatch': 401,
  'User Not Found': 401,
  'Token Expired': 400
}

module.exports = API

API.prototype.publicKey = publicKey
API.prototype.signup = signup
API.prototype.confirm = confirm
API.prototype.login = login
API.prototype.changePasswordRequest = changePasswordRequest
API.prototype.changePassword = changePassword
API.prototype.magicRequest = magicRequest
API.prototype.magicLogin = magicLogin
API.prototype.googleAuth = googleAuth
API.prototype.googleCallback = googleCallback
API.prototype.expired = expired

function API (opts) {
  if (!(this instanceof API)) return new API(opts)

  this.sendEmail = opts.sendEmail
  this.Tokens = Tokens(opts)
  this.Users = Users(opts.dbUsers)
  this.Expiry = opts.dbExpiry ? Expiry(opts.dbExpiry) : null

  const { googleClientId, googleClientSecret, googleRedirectUrl } = opts
  const shouldGoogle = googleClientId && googleClientSecret && googleRedirectUrl

  if (shouldGoogle) this.google = Google(opts, this.Tokens)
}

function publicKey (req, res, opts, cb) {
  res.end(
    JSON.stringify({
      success: true,
      data: {
        publicKey: this.Tokens.publicKey
      }
    })
  )
}

function signup (req, res, opts, cb) {
  parseBody(req, res, (err, userData, audience) => {
    if (err) return cb(err)

    const { email, password: pass, confirmUrl } = userData

    this.Users.createUser(email, pass, audience, (err, user) => {
      if (err) {
        err.statusCode = clientErrors[err.message] || 500
        return cb(err)
      }

      const emailOpts = {
        ...userData,
        type: 'signup',
        email,
        confirmUrl: emailLink(confirmUrl, email, 'confirmToken', user.data.confirmToken),
        confirmToken: user.data.confirmToken
      }
      delete emailOpts.password

      this.sendEmail(emailOpts, err => {
        if (err) return cb(err)

        res.writeHead(201, { 'Content-Type': 'application/json' })
        res.end(
          JSON.stringify({
            success: true,
            message: 'User created. Check email for confirmation link.',
            data: {
              email: user.email,
              createdDate: user.createdDate
            }
          })
        )
      })
    })
  })
}

function confirm (req, res, opts, cb) {
  parseBody(req, res, (err, userData, audience) => {
    if (err) return cb(err)

    const { email, confirmToken } = userData

    this.Users.confirmUser(email, confirmToken, audience, err => {
      if (err) {
        err.statusCode = clientErrors[err.message] || 500
        return cb(err)
      }

      const token = this.Tokens.encode(email, audience, 'confirm')
      res.writeHead(202, { 'Content-Type': 'application/json' })
      res.end(
        JSON.stringify({
          success: true,
          message: 'User confirmed.',
          data: {
            authToken: token
          }
        })
      )
    })
  })
}

function login (req, res, opts, cb) {
  parseBody(req, res, (err, userData, audience) => {
    if (err) return cb(err)

    const { email, password: pass } = userData

    this.Users.checkPassword(email, pass, (err, user) => {
      if (err && ['Password Mismatch', 'User Not Found'].includes(err.message)) {
        return cb(Object.assign(new Error('Invalid credentials'), { statusCode: 401 }))
      }
      if (err) return cb(err)

      const isConfirmed = (user.data || {}).emailConfirmed
      if (!isConfirmed) {
        err = new Error('User Not Confirmed')
        err.statusCode = clientErrors[err.message] || 500
        return cb(err)
      }

      const token = this.Tokens.encode(email, audience, 'password')
      res.writeHead(202, { 'Content-Type': 'application/json' })
      res.end(
        JSON.stringify({
          success: true,
          message: 'Login successful.',
          data: {
            authToken: token
          }
        })
      )
    })
  })
}

function changePasswordRequest (req, res, opts, cb) {
  parseBody(req, res, (err, userData, audience) => {
    if (err) return cb(err)

    const { email, changeUrl } = userData

    this.Users.createChangeToken(email, audience, (err, changeToken) => {
      if (err) return cb(err)

      const emailOpts = {
        ...userData,
        type: 'change-password-request',
        email,
        changeUrl: emailLink(changeUrl, email, 'changeToken', changeToken),
        changeToken
      }

      this.sendEmail(emailOpts, err => {
        if (err) return cb(err)

        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(
          JSON.stringify({
            success: true,
            message:
              'Change password request received. Check email for confirmation link.'
          })
        )
      })
    })
  })
}

function changePassword (req, res, opts, cb) {
  parseBody(req, res, (err, userData, audience) => {
    if (err) return cb(err)

    const { email, password, changeToken } = userData

    this.Users.changePassword(email, password, changeToken, audience, err => {
      if (err) {
        err.statusCode = clientErrors[err.message] || 500
        return cb(err)
      }

      this.Users.checkPassword(email, password, (err, user) => {
        if (err) return cb(err)

        const authToken = this.Tokens.encode(email, audience, 'change-password')
        const hash = this.Users.hashEmail(email)
        if (this.Expiry) {
          this.Expiry.set(hash, (err, data) => {
            if (err) return cb(err)
          })
        }

        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(
          JSON.stringify({
            success: true,
            message: 'Password changed.',
            data: {
              authToken
            }
          })
        )
      })
    })
  })
}

function magicRequest (req, res, opts, cb) {
  parseBody(req, res, (err, userData, audience) => {
    if (err) return cb(err)

    const { email, magicUrl } = userData

    this.Users.createMagicToken(email, audience, (err, magicToken) => {
      if (err) return cb(err)

      const emailOpts = {
        ...userData,
        type: 'magic-request',
        email,
        magicUrl: emailLink(magicUrl, email, 'magicToken', magicToken),
        magicToken
      }

      this.sendEmail(emailOpts, err => {
        if (err) return cb(err)

        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(
          JSON.stringify({
            success: true,
            message:
              'Magic login request received. Check email for confirmation link.'
          })
        )
      })
    })
  })
}

function magicLogin (req, res, opts, cb) {
  parseBody(req, res, (err, userData, audience) => {
    if (err) return cb(err)

    const { email, magicToken } = userData

    this.Users.checkMagicToken(email, magicToken, audience, (err, user) => {
      if (err) {
        err.statusCode = clientErrors[err.message] || 500
        return cb(err)
      }

      const authToken = this.Tokens.encode(email, audience, 'magic')

      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(
        JSON.stringify({
          success: true,
          message: 'Magic login successful.',
          data: {
            authToken
          }
        })
      )
    })
  })
}

function googleAuth (req, res, opts, cb) {
  this.google.auth(req, res, opts, cb)
}

function googleCallback (req, res, opts, cb) {
  this.google.callback(req, res, opts, cb)
}

function badRequest (message) {
  const err = new Error(message)
  err.statusCode = 400
  return err
}

function expired (req, res, opts, cb) {
  const oneMonth = 30 * 24 * 60 * 60 * 1000
  const since = new Date(Date.now() - oneMonth)
  res.writeHead(200, { 'Content-Type': 'application/json' })
  this.Expiry.getSince(since.toISOString(), (err, list) => {
    if (err) return cb(err)
    res.end(JSON.stringify(list))
  })
}

function emailLink (link, email, key, token) {
  if (!link) return link
  const url = new URL(link)
  url.searchParams.set(key, token)
  url.searchParams.set('email', email)
  return url.href
}

function parseBody (req, res, cb) {
  // Browser Origin labels the app; it is not proof of a user's identity.
  const audience = req.headers.origin
  if (!Tokens.isOrigin(audience)) return cb(badRequest('Invalid application origin'))
  jsonBody(req, res, (err, parsed) => {
    if (err || !parsed || typeof parsed.email !== 'string') {
      return cb(badRequest('Invalid request'))
    }
    parsed.email = parsed.email.toLowerCase()
    for (const link of [parsed.confirmUrl, parsed.changeUrl, parsed.magicUrl]) {
      if (link == null || link === '') continue
      try {
        const url = new URL(link)
        if (typeof link !== 'string' || url.protocol !== 'https:' ||
            url.origin !== audience || url.username || url.password) {
          return cb(badRequest('Invalid email link'))
        }
      } catch {
        return cb(badRequest('Invalid email link'))
      }
    }
    cb(null, parsed, audience)
  })
}
