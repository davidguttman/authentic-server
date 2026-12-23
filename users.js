const crypto = require('crypto')
const ulevel = require('dg-level-userdb')
const { Level } = require('level')

module.exports = Users

function Users (db) {
  if (!(this instanceof Users)) return new Users(db)

  const adapted = typeof db === 'string' ? createLevelDB(db) : this.adaptDB(db)
  this.db = ulevel(adapted)

  return this
}

Users.prototype.adaptDB = function (dbObj) {
  return {
    get: (keys, cb) => {
      const key = isLevelDB(dbObj) ? keys : keys.split('user:')[1]
      dbObj.get(key, (err, val) => {
        if (err) return cb(err)
        if (val === undefined) {
          err = new Error(`Key not found in database [${key}]`)
          err.notFound = true
          err.status = 404
        }
        cb(err, val)
      })
    },
    put: (keys, val, cb) => {
      const key = isLevelDB(dbObj) ? keys : keys.split('user:')[1]
      dbObj.put(key, val, cb)
    }
  }
}

Users.prototype.findUser = function (email, cb) {
  email = email || ''
  this.db.findUser(email.toLowerCase(), (err, user) => {
    if (err && err.notFound) {
      err = new Error('User Not Found')
    }
    cb(err, user)
  })
}

Users.prototype.checkPassword = function (email, pass, cb) {
  email = email || ''
  pass = pass || ''
  this.db.checkPassword(email.toLowerCase(), pass, (err, user) => {
    if (err) {
      if (err === 'password mismatch') {
        err = new Error('Password Mismatch')
      }
      if (err === 'could not find user') {
        err = new Error('User Not Found')
      }
      return cb(err)
    }

    return cb(null, user)
  })
}

Users.prototype.createUser = function (email, password, audience, cb) {
  if (!validEmail(email)) return cb(new Error('Invalid Email'))
  if (!validPassword(password)) return cb(new Error('Invalid Password'))

  this.findUser(email, (err, user) => {
    if (!err && user) return cb(new Error('User Exists'))

    generateToken(30, (err, token) => {
      if (err) return cb(err)

      const data = { emailConfirmed: false, confirmToken: token, confirmAudience: audience }

      this.db.addUser(email, password, data, err => {
        if (err) return cb(err)

        this.findUser(email, cb)
      })
    })
  })
}

Users.prototype.confirmUser = function (email, token, origin, cb) {
  this.findUser(email, (err, user) => {
    if (err) return cb(err)

    if (user.data.emailConfirmed === true) {
      return cb(new Error('Already Confirmed'))
    }

    const audience = user.data.confirmAudience
    if (!matchesChallenge(user.data.confirmToken, token, audience, origin)) {
      return cb(new Error('Token Mismatch'))
    }

    user.data.emailConfirmed = true
    user.data.confirmToken = undefined
    user.data.confirmAudience = undefined

    this.db.modifyUser(email, user.data, err => cb(err, audience))
  })
}

Users.prototype.changePassword = function (email, password, token, origin, cb) {
  if (!token) return cb(new Error('Invalid Token'))
  if (!validPassword(password)) return cb(new Error('Invalid Password'))

  this.findUser(email, (err, user) => {
    if (err) return cb(err)

    if (!user.data.changeToken) return cb(new Error('Token Expired'))

    const audience = user.data.changeAudience
    if (!matchesChallenge(user.data.changeToken, token, audience, origin)) {
      return cb(new Error('Token Mismatch'))
    }

    if (!(user.data.changeExpires > Date.now())) {
      return cb(new Error('Token Expired'))
    }

    this.db.changePassword(email, password, err => {
      if (err) return cb(err)

      user.data.changeToken = undefined
      user.data.changeAudience = undefined
      user.data.changeExpires = undefined
      user.data.emailConfirmed = true

      this.db.modifyUser(email, user.data, err => cb(err, audience))
    })
  })
}

Users.prototype.createChangeToken = function (email, audience, expires, cb) {
  if (typeof expires === 'function') {
    cb = expires
    expires = Date.now() + 2 * 24 * 3600 * 1000
  }

  this.findUser(email, (err, user) => {
    if (err) {
      if (err.message === 'User Not Found') {
        // Create user and try again
        return this.createWithPasswordChange(email, audience, expires, cb)
      }
      return cb(err)
    }

    if (user.data == null) user.data = {}

    const tokenValid =
      user.data.changeAudience === audience &&
      user.data.changeToken && user.data.changeExpires >= Date.now()

    if (tokenValid) return cb(null, user.data.changeToken)

    generateToken(30, (err, token) => {
      if (err) return cb(err)

      user.data.changeToken = token
      user.data.changeAudience = audience
      user.data.changeExpires = expires

      this.db.modifyUser(email, user.data, err => {
        if (err) return cb(err)

        cb(null, token)
      })
    })
  })
}

Users.prototype.createWithPasswordChange = function (email, audience, expires, cb) {
  if (typeof expires === 'function') {
    cb = expires
    expires = Date.now() + 90 * 24 * 3600 * 1000
  }

  generateToken(16, (err, pw) => {
    if (err) return cb(err)
    this.createUser(email, pw, audience, (err, user) => {
      if (err) return cb(err)

      this.confirmUser(email, user.data.confirmToken, audience, err => {
        if (err) return cb(err)

        this.createChangeToken(email, audience, expires, cb)
      })
    })
  })
}

Users.prototype.createMagicToken = function (email, audience, expires, cb) {
  if (typeof expires === 'function') {
    cb = expires
    expires = Date.now() + 2 * 24 * 3600 * 1000
  }

  this.findUser(email, (err, user) => {
    if (err) {
      if (err.message === 'User Not Found') {
        // Create user and try again
        return this.createWithMagicToken(email, audience, expires, cb)
      }
      return cb(err)
    }

    if (user.data == null) user.data = {}

    const tokenValid =
      user.data.magicAudience === audience &&
      user.data.magicToken && user.data.magicExpires >= Date.now()

    if (tokenValid) return cb(null, user.data.magicToken)

    generateToken(30, (err, token) => {
      if (err) return cb(err)

      user.data.magicToken = token
      user.data.magicAudience = audience
      user.data.magicExpires = expires

      this.db.modifyUser(email, user.data, err => {
        if (err) return cb(err)

        cb(null, token)
      })
    })
  })
}

Users.prototype.createWithMagicToken = function (email, audience, expires, cb) {
  if (typeof expires === 'function') {
    cb = expires
    expires = Date.now() + 2 * 24 * 3600 * 1000
  }

  generateToken(16, (err, password) => {
    if (err) return cb(err)

    this.createUser(email, password, audience, (err, user) => {
      if (err) return cb(err)

      this.confirmUser(email, user.data.confirmToken, audience, err => {
        if (err) return cb(err)

        this.createMagicToken(email, audience, expires, cb)
      })
    })
  })
}

Users.prototype.checkMagicToken = function (email, token, origin, cb) {
  this.findUser(email, (err, user) => {
    if (err) return cb(err)

    const audience = user.data.magicAudience
    if (!matchesChallenge(user.data.magicToken, token, audience, origin)) {
      return cb(new Error('Token Mismatch'))
    }

    if (!(user.data.magicExpires > Date.now())) {
      return cb(new Error('Token Expired'))
    }

    user.data.magicToken = undefined
    user.data.magicAudience = undefined
    user.data.magicExpires = undefined
    user.data.emailConfirmed = true

    this.db.modifyUser(email, user.data, err => cb(err, audience))
  })
}

Users.prototype.hashEmail = function (email) {
  return crypto.createHash('sha256').update(email).digest('hex')
}

// A pre-upgrade link can be redeemed anywhere but remains unscoped. Only the
// stored audience, never the redemption request, flows into the session.
function matchesChallenge (storedToken, token, audience, origin) {
  return !!token && storedToken === token && (audience === undefined || audience === origin)
}

function generateToken (len, encoding, cb) {
  len = len || 1
  if (typeof encoding === 'function') {
    cb = encoding
    encoding = 'hex'
  }
  encoding = encoding || 'hex'

  crypto.randomBytes(len, (ex, buf) => {
    cb(null, buf.toString(encoding))
  })
}

function validEmail (email) {
  email = email || ''
  return /^[^@]+@[^@]+\.\w{2,}$/.test(email)
}

function validPassword (password) {
  password = password || ''
  return password.length >= 6
}

function createLevelDB (location) {
  return new Level(location, { valueEncoding: 'json' })
}

function isLevelDB (db) {
  return db && db.constructor && /Level/.test(db.constructor.name)
}
