const fs = require('fs')
const { Readable } = require('node:stream')
const path = require('path')
const tape = require('tape')
const jwt = require('jsonwebtoken')
const origin = 'https://example.com'
const { MemoryLevel } = require('memory-level')

const Authentic = require('../')

const db = new MemoryLevel({ valueEncoding: 'json' })

const Users = require('../users')(db)

const publicKey = fs.readFileSync(path.join(__dirname, 'rsa-public.pem'))
const privateKey = fs.readFileSync(path.join(__dirname, 'rsa-private.pem'))

const Tokens = require('../tokens')({
  issueAudience: true,
  publicKey,
  privateKey
})

let lastEmail

const options = {
  dbUsers: db,
  dbExpiry: db,
  publicKey,
  privateKey,
  sendEmail: (email, cb) => {
    lastEmail = email
    setImmediate(cb)
  }
}
const legacy = Authentic(options)
const auth = Authentic({ ...options, issueAudience: true })

const googleAuth = Authentic({
  issueAudience: true,
  dbUsers: db,
  dbExpiry: db,
  publicKey,
  privateKey,
  sendEmail: (email, cb) => setImmediate(cb),
  googleClientId: 'test-client-id',
  googleClientSecret: 'test-client-secret',
  googleRedirectUrl: 'https://example.com/auth/google/callback'
})

tape('Auth: should reject malformed Google callback state', t => {
  const url = '/auth/google/callback?code=test&state=%7Bbad'
  const opts = { method: 'GET' }

  request(googleAuth, url, opts, (err, res) => {
    t.ifError(err, 'should not crash the server')
    t.equal(res.statusCode, 400, 'should return a client error')

    const data = JSON.parse(res.body)
    t.equal(data.success, false, 'should not succeed')
    t.equal(data.error, 'Invalid Google state', 'should explain error')

    t.end()
  })
})

tape('Auth: should reject Google callback without a code', t => {
  const state = encodeURIComponent(JSON.stringify({
    redirectUrl: 'https://example.com/complete'
  }))
  const url = `/auth/google/callback?state=${state}`
  const opts = { method: 'GET' }

  request(googleAuth, url, opts, (err, res) => {
    t.ifError(err, 'should not crash the server')
    t.equal(res.statusCode, 400, 'should return a client error')

    const data = JSON.parse(res.body)
    t.equal(data.success, false, 'should not succeed')
    t.equal(data.error, 'code is required', 'should explain error')

    t.end()
  })
})

tape('Auth: should get public-key', t => {
  const url = '/auth/public-key'
  const opts = { method: 'GET' }

  request(auth, url, opts, (err, res) => {
    t.ifError(err, 'should not error')
    const data = JSON.parse(res.body)

    t.equal(data.success, true, 'should succeed')
    t.equal(data.data.publicKey.length, 800, 'should have publicKey')

    t.end()
  })
})

tape('Auth: Signup: should be able to sign up', t => {
  const postData = {
    email: 'david@scalehaus.io',
    password: 'swordfish',
    confirmUrl: 'https://example.com/confirm'
  }

  post('/auth/signup', postData, (err, res) => {
    t.ifError(err, 'should not error')

    t.equal(res.statusCode, 201)

    const data = JSON.parse(res.body)
    t.equal(data.success, true, 'should succeed')
    t.equal(
      data.message,
      'User created. Check email for confirmation link.',
      'should have message'
    )
    t.equal(data.data.email, 'david@scalehaus.io', 'should have email')
    t.equal(data.data.createdDate.length, 24, 'should have createdDate')

    t.end()
  })
})

tape('Auth: Login: should fail without confirm', t => {
  const postData = { email: 'david@scalehaus.io', password: 'swordfish' }

  post('/auth/login', postData, (err, res) => {
    t.ifError(err, 'should not error')

    t.equal(res.statusCode, 401)

    const data = JSON.parse(res.body)
    t.equal(data.success, false, 'should not succeed')
    t.equal(data.error, 'User Not Confirmed', 'should have error')

    t.end()
  })
})

tape('Auth: Signup: sendEmail should get email options', t => {
  const postData = {
    email: 'email@scalehaus.io',
    password: 'swordfish',
    confirmUrl: 'https://example.com/confirm',
    from: 'from@somewhere.com',
    subject: 'Client Defined Subject',
    html: '<h1>Welcome</h1><p><a href="{{confirmUrl}}">Confirm</a></p>'
  }

  post('/auth/signup', postData, (err, res) => {
    t.ifError(err, 'should not error')
    t.equal(res.statusCode, 201)

    t.notOk(lastEmail.password, 'should not have password')
    t.equal(lastEmail.from, postData.from, 'should have from')
    t.equal(lastEmail.subject, postData.subject, 'should have subject')
    t.equal(lastEmail.html, postData.html, 'should have html')

    t.end()
  })
})

tape('Auth: Signup: should error for existing user', t => {
  const postData = {
    email: 'david@scalehaus.io',
    password: 'swordfish',
    confirmUrl: 'https://example.com/confirm'
  }

  post('/auth/signup', postData, (err, res) => {
    t.ifError(err, 'should not error')

    t.equal(res.statusCode, 400)

    const data = JSON.parse(res.body)
    t.notEqual(data.success, true, 'should not succeed')
    t.equal(data.error, 'User Exists', 'should have error')

    t.end()
  })
})

tape('Auth: Confirm: should error for mismatch', t => {
  const postData = { email: 'david@scalehaus.io', confirmToken: 'incorrect' }

  post('/auth/confirm', postData, (err, res) => {
    t.ifError(err, 'should not error')

    t.equal(res.statusCode, 401)

    const data = JSON.parse(res.body)
    t.equal(data.success, false, 'should not succeed')
    t.equal(data.error, 'Token Mismatch')

    t.end()
  })
})

tape('Auth: Confirm: should confirm user', t => {
  Users.findUser('david@scalehaus.io', (err, user) => {
    t.ifError(err, 'should not error')

    const postData = {
      email: 'david@scalehaus.io',
      confirmToken: user.data.confirmToken
    }

    post('/auth/confirm', postData, (err, res) => {
      t.ifError(err, 'should not error')

      t.equal(res.statusCode, 202)

      const data = JSON.parse(res.body)
      t.equal(data.success, true, 'should succeed')
      t.equal(data.message, 'User confirmed.', 'should have message')

      Tokens.decode(data.data.authToken, origin, (err, payload) => {
        t.equal(payload.aud, origin, 'exact application audience')
        t.equal(payload.authMethod, 'confirm', 'signed login method')
        t.equal(payload.exp - payload.iat, 30 * 24 * 60 * 60, '30 day lifetime')
        t.ifError(err, 'should not error')

        t.equal(
          payload.email,
          'david@scalehaus.io',
          'payload should have email'
        )
        t.ok(payload.iat, 'should have iat')

        t.end()
      })
    })
  })
})

tape('Auth: Login: should error for unknown user', t => {
  const postData = {
    email: 'notdavid@scalehaus.io',
    password: 'not swordfish'
  }

  post('/auth/login', postData, (err, res) => {
    t.ifError(err, 'should not error')

    t.equal(res.statusCode, 401)

    const data = JSON.parse(res.body)
    t.equal(data.success, false, 'should not succeed')
    t.equal(data.error, 'User Not Found', 'should have error message')

    t.end()
  })
})

tape('Auth: Login: should error for wrong pass', t => {
  const postData = {
    email: 'david@scalehaus.io',
    password: 'not swordfish'
  }

  post('/auth/login', postData, (err, res) => {
    t.ifError(err, 'should not error')

    t.equal(res.statusCode, 401)

    const data = JSON.parse(res.body)
    t.equal(data.success, false, 'should not succeed')
    t.equal(data.error, 'Password Mismatch', 'should have error message')

    t.end()
  })
})

tape('Auth: Login: should login', t => {
  const postData = {
    email: 'david@scalehaus.io',
    password: 'swordfish',
    aud: 'https://other.example',
    audience: 'https://other.example',
    authMethod: 'google'
  }

  post('/auth/login', postData, (err, res) => {
    t.ifError(err, 'should not error')

    t.equal(res.statusCode, 202)

    const data = JSON.parse(res.body)
    t.equal(data.success, true, 'should succeed', 'should succeed')
    t.equal(data.message, 'Login successful.', 'should have message')

    Tokens.decode(data.data.authToken, origin, (err, payload) => {
      t.equal(payload.aud, origin, 'exact application audience')
      t.equal(payload.authMethod, 'password', 'signed login method')
      t.equal(payload.exp - payload.iat, 30 * 24 * 60 * 60, '30 day lifetime')
      t.ifError(err, 'should not error')

      t.equal(payload.email, 'david@scalehaus.io', 'payload should have email')
      t.ok(payload.iat, 'should have iat')
      t.ok(payload.exp, 'should have exp')
      t.end()
    })
  })
})

tape('Auth: Change Password Request', t => {
  const postData = {
    email: 'david@scalehaus.io',
    changeUrl: 'https://example.com/change'
  }

  post('/auth/change-password-request', postData, (err, res) => {
    t.ifError(err, 'should not error')

    t.equal(res.statusCode, 200)

    const data = JSON.parse(res.body)
    t.ok(data.success, 'should succeed')
    t.equal(
      data.message,
      'Change password request received. Check email for confirmation link.'
    )

    Users.findUser(postData.email, (err, user) => {
      t.ifError(err, 'should not error')

      t.equal(user.data.emailConfirmed, true, 'email should be confirmed')
      t.equal(user.data.changeToken.length, 60, 'should have change token')
      t.ok(user.data.changeExpires > Date.now(), 'should have changeExpires')

      t.end()
    })
  })
})

tape('Auth: Change Password Request should fix case', t => {
  const postData = {
    email: 'TitleCase24@scalehaus.io',
    changeUrl: 'https://example.com/change'
  }

  post('/auth/change-password-request', postData, (err, res) => {
    t.ifError(err, 'should not error')

    t.equal(res.statusCode, 200)

    const data = JSON.parse(res.body)
    t.ok(data.success, 'should succeed')
    t.equal(
      data.message,
      'Change password request received. Check email for confirmation link.'
    )

    Users.findUser(postData.email.toLowerCase(), (err, user) => {
      t.ifError(err, 'should not error')

      t.equal(user.data.emailConfirmed, true, 'email should be confirmed')
      t.equal(user.data.changeToken.length, 60, 'should have change token')
      t.ok(user.data.changeExpires > Date.now(), 'should have changeExpires')

      t.end()
    })
  })
})

tape('Auth: Change Password Request: will create confirmed user', t => {
  const postData = {
    email: 'unknownuser@scalehaus.io',
    changeUrl: 'https://example.com/change'
  }

  post('/auth/change-password-request', postData, (err, res) => {
    t.ifError(err, 'should not error')

    t.equal(res.statusCode, 200)

    const data = JSON.parse(res.body)
    t.ok(data.success, 'should succeed')
    t.equal(
      data.message,
      'Change password request received. Check email for confirmation link.'
    )

    Users.findUser(postData.email, (err, user) => {
      t.ifError(err, 'should not error')

      t.equal(user.data.emailConfirmed, true, 'email should be confirmed')
      t.equal(user.data.changeToken.length, 60, 'should have change token')
      t.ok(user.data.changeExpires > Date.now(), 'should have changeExpires')

      t.end()
    })
  })
})

tape('Auth: Change Password Request: sendEmail should get email options', t => {
  const postData = {
    email: 'email@scalehaus.io',
    changeUrl: 'https://example.com/change',
    from: 'from@somewhere.com',
    subject: 'Change PW Subject',
    html: '<h1>Change PW</h1><p><a href="{{changeUrl}}">Change</a></p>'
  }

  post('/auth/change-password-request', postData, (err, res) => {
    t.ifError(err, 'should not error')
    t.equal(res.statusCode, 200)

    t.equal(lastEmail.from, postData.from, 'should have from')
    t.equal(lastEmail.subject, postData.subject, 'should have subject')
    t.equal(lastEmail.html, postData.html, 'should have html')

    t.end()
  })
})

tape('Auth: Change Password: should error with wrong token', t => {
  const postData = {
    email: 'david@scalehaus.io',
    changeToken: 'wrong token',
    password: 'newpass'
  }

  post('/auth/change-password', postData, (err, res) => {
    t.ifError(err, 'should not error')

    t.equal(res.statusCode, 401)

    const data = JSON.parse(res.body)
    t.equal(data.success, false, 'should not succeed')
    t.equal(data.error, 'Token Mismatch', 'should have error')
    t.notOk((data.data || {}).authToken, 'should not have token')

    t.end()
  })
})

tape('Auth: Change Password: should change password and login', t => {
  Users.findUser('david@scalehaus.io', (err, user) => {
    t.ifError(err, 'should not error')

    const postData = {
      email: 'david@scalehaus.io',
      changeToken: user.data.changeToken,
      password: 'newpass'
    }

    post('/auth/change-password', postData, (err, res) => {
      t.ifError(err, 'should not error')

      t.equal(res.statusCode, 200)

      const data = JSON.parse(res.body)
      t.equal(data.success, true, 'should succeed')
      t.equal(data.message, 'Password changed.', 'should have message')

      Tokens.decode(data.data.authToken, origin, (err, payload) => {
        t.equal(payload.aud, origin, 'exact application audience')
        t.equal(payload.authMethod, 'change-password', 'signed login method')
        t.equal(payload.exp - payload.iat, 30 * 24 * 60 * 60, '30 day lifetime')
        t.ifError(err, 'should not error')

        t.equal(
          payload.email,
          'david@scalehaus.io',
          'payload should have email'
        )
        t.ok(payload.iat, 'should have iat')
        t.ok(payload.exp, 'should have exp')
        t.end()
      })
    })
  })
})

tape('Auth: Change Password: should error with expired token', t => {
  const postData = {
    email: 'david@scalehaus.io',
    changeToken: 'expired token',
    password: 'newpass2'
  }

  post('/auth/change-password', postData, (err, res) => {
    t.ifError(err, 'should not error')

    t.equal(res.statusCode, 400)

    const data = JSON.parse(res.body)
    t.equal(data.success, false, 'should not succeed')
    t.equal(data.error, 'Token Expired', 'should have error')
    t.notOk((data.data || {}).authToken, 'should not have token')

    t.end()
  })
})

tape(
  'Auth: Magic Request & Login: existing user should be able to get in via magic-request and magic-login',
  t => {
    const postData = {
      email: 'david@scalehaus.io',
      magicUrl: 'https://example.com/magic-login'
    }

    post('/auth/magic-request', postData, (err, res) => {
      t.ifError(err, 'should not error')

      t.equal(res.statusCode, 200)

      const data = JSON.parse(res.body)
      t.equal(data.success, true, 'Magic request should succeed')
      t.equal(
        data.message,
        'Magic login request received. Check email for confirmation link.',
        'should have correct message'
      )

      // Simulate clicking the magic link received in the email
      const magicLoginData = {
        email: 'david@scalehaus.io',
        magicToken: lastEmail.magicToken // Assuming lastEmail is accessible and contains the magicToken
      }

      post('/auth/magic-login', magicLoginData, (err, res) => {
        t.ifError(err, 'should not error')

        t.equal(res.statusCode, 200)

        const loginData = JSON.parse(res.body)
        t.equal(loginData.success, true, 'Magic login should succeed')
        t.ok(loginData.data.authToken, 'should have authToken')

        Tokens.decode(loginData.data.authToken, origin, (err, payload) => {
          t.equal(payload.aud, origin, 'exact application audience')
          t.equal(payload.authMethod, 'magic', 'signed login method')
          t.equal(payload.exp - payload.iat, 30 * 24 * 60 * 60, '30 day lifetime')
          t.ifError(err, 'should not error')

          t.equal(
            payload.email,
            'david@scalehaus.io',
            'payload should have email'
          )
          t.ok(payload.iat, 'should have iat')
          t.ok(payload.exp, 'should have exp')

          // Test login with password for existing user
          const loginWithPasswordData = {
            email: 'david@scalehaus.io',
            password: 'newpass'
          }

          post('/auth/login', loginWithPasswordData, (err, res) => {
            t.ifError(err, 'should not error on password login')

            t.equal(
              res.statusCode,
              202,
              'status code should be 202 for password login'
            )

            const passwordLoginData = JSON.parse(res.body)
            t.equal(
              passwordLoginData.success,
              true,
              'Password login should succeed'
            )
            t.ok(
              passwordLoginData.data.authToken,
              'should have authToken on password login'
            )

            Tokens.decode(passwordLoginData.data.authToken, origin, (err, payload) => {
              t.equal(payload.aud, origin, 'exact application audience')
              t.equal(payload.authMethod, 'password', 'signed login method')
              t.equal(payload.exp - payload.iat, 30 * 24 * 60 * 60, '30 day lifetime')
              t.ifError(
                err,
                'should not error on decoding authToken from password login'
              )

              t.equal(
                payload.email,
                'david@scalehaus.io',
                'payload from password login should have email'
              )
              t.ok(payload.iat, 'should have iat on password login')
              t.ok(payload.exp, 'should have exp on password login')

              t.end()
            })
          })
        })
      })
    })
  }
)

tape(
  'Auth: Magic Login: unknown user should be able to get in via magic login',
  t => {
    const postData = {
      email: 'unknown@scalehaus.io',
      magicUrl: 'https://example.com/magic-login'
    }

    post('/auth/magic-request', postData, (err, res) => {
      t.ifError(err, 'should not error')

      t.equal(res.statusCode, 200)

      const data = JSON.parse(res.body)
      t.equal(data.success, true, 'should succeed')
      t.equal(
        data.message,
        'Magic login request received. Check email for confirmation link.',
        'should have message'
      )

      // Simulate clicking the magic link received in the email
      const magicLoginData = {
        email: 'unknown@scalehaus.io',
        magicToken: lastEmail.magicToken // Assuming lastEmail is accessible and contains the magicToken
      }

      post('/auth/magic-login', magicLoginData, (err, res) => {
        t.ifError(err, 'should not error')

        t.equal(res.statusCode, 200)

        const loginData = JSON.parse(res.body)
        t.equal(loginData.success, true, 'should succeed')
        t.ok(loginData.data.authToken, 'should have authToken')

        Tokens.decode(loginData.data.authToken, origin, (err, payload) => {
          t.equal(payload.aud, origin, 'exact application audience')
          t.equal(payload.authMethod, 'magic', 'signed login method')
          t.equal(payload.exp - payload.iat, 30 * 24 * 60 * 60, '30 day lifetime')
          t.ifError(err, 'should not error')

          t.equal(
            payload.email,
            'unknown@scalehaus.io',
            'payload should have email'
          )
          t.ok(payload.iat, 'should have iat')
          t.ok(payload.exp, 'should have exp')
          t.end()
        })
      })
    })
  }
)

tape('Auth: Magic Login: should fail with invalid magic token', t => {
  const postData = {
    email: 'unknown@scalehaus.io',
    magicToken: 'invalid-token'
  }

  post('/auth/magic-login', postData, (err, res) => {
    t.ifError(err, 'should not error')

    t.equal(res.statusCode, 401, 'should return 401 Unauthorized')

    const data = JSON.parse(res.body)
    t.equal(data.success, false, 'should fail')
    t.equal(
      data.error,
      'Token Mismatch',
      'should return token mismatch message'
    )
    t.notOk((data.data || {}).authToken, 'should not have token')

    t.end()
  })
})

tape('Auth: Password Change Tracking', t => {
  // Step 1: Create a user
  const userData = {
    email: 'pwchange@example.com',
    password: 'initialPassword',
    confirmUrl: 'https://example.com/confirm'
  }
  post('/auth/signup', userData, (err, res) => {
    t.error(err, 'No error on signup')
    t.equal(res.statusCode, 201, 'User created')

    // Step 2: Retrieve the confirmation token
    Users.findUser(userData.email, (err, user) => {
      t.ifError(err, 'should not error')

      const confirmData = {
        email: userData.email,
        confirmToken: user.data.confirmToken
      }

      // Step 3: Confirm the user
      post('/auth/confirm', confirmData, (err, res) => {
        t.error(err, 'No error on confirmation')
        t.equal(res.statusCode, 202, 'User confirmed')

        // Step 4: Check that the user is not in the recent changes list
        get('/auth/expired', (err, res) => {
          t.error(err, 'No error fetching password changes')
          const data = JSON.parse(res.body)
          const hash = Users.hashEmail(userData.email)
          t.equal(data[hash], undefined, 'User should not be in the list initially')

          // Step 5: Request a password change
          const changeRequestData = {
            email: userData.email,
            changeUrl: 'https://example.com/change-password'
          }
          post('/auth/change-password-request', changeRequestData, (err, res) => {
            t.error(err, 'No error on change password request')
            t.equal(res.statusCode, 200, 'Change password request received')

            // Step 6: Retrieve the change token
            Users.findUser(userData.email, (err, user) => {
              t.ifError(err, 'should not error')

              const updateData = {
                email: userData.email,
                password: 'newPassword',
                changeToken: user.data.changeToken
              }

              // Step 7: Change the user's password
              post('/auth/change-password', updateData, (err, res) => {
                t.error(err, 'No error on password change')
                t.equal(res.statusCode, 200, 'Password changed')

                // Step 8: Check that the user is now in the recent changes list
                get('/auth/expired', (err, res) => {
                  t.error(err, 'No error fetching password changes after update')
                  const data = JSON.parse(res.body)
                  t.ok(data[hash], 'User should be in the list after password change')

                  t.end()
                })
              })
            })
          })
        })
      })
    })
  })
})

function post (url, data, cb) {
  request(auth, url, { method: 'POST', headers: { origin } }, cb, data)
}

function get (url, cb) {
  request(auth, url, { method: 'GET' }, cb)
}

// Exercise the actual router and body parser without a network listener.
function request (handler, url, opts, cb, data) {
  const req = Readable.from(data ? [Buffer.from(JSON.stringify(data))] : [])
  req.url = url
  req.method = opts.method
  req.headers = { 'content-type': 'application/json', ...opts.headers }
  const res = {
    statusCode: 200,
    setHeader () {},
    writeHead (status) { this.statusCode = status },
    end (body) { cb(null, { statusCode: this.statusCode, body }) }
  }
  handler(req, res)
}

function send (handler, path, origin, data) {
  return new Promise((resolve, reject) => {
    const headers = origin === undefined ? {} : { origin }
    request(handler, '/auth/' + path, { method: 'POST', headers }, (err, res) => {
      if (err) return reject(err)
      resolve({ status: res.statusCode, ...JSON.parse(res.body) })
    }, data)
  })
}

function session (result) {
  return jwt.verify(result.data.authToken, publicKey, { algorithms: ['RS256'] })
}

tape('Auth: malformed origins fail before scoped login', t => {
  const invalid = ['https://example.com/', 'https://x@example.com', ['https://example.com']]
  t.plan(invalid.length)
  for (const origin of invalid) {
    request(auth, '/auth/login', { method: 'POST', headers: { origin } }, (err, res) => {
      if (err) return t.fail(err.message)
      t.equal(res.statusCode, 400, 'must have one canonical application origin')
    }, { email: 'nobody@example.com', audience: 'https://example.com' })
  }
})

tape('Auth: default logins retain 5.0.0 claims; opted-in logins also work without an Origin', async t => {
  const data = { email: 'compat@example.com', password: 'new-password', aud: origin, audience: origin, authMethod: 'google' }
  const signup = await send(legacy, 'signup', undefined, data)
  t.equal(signup.status, 201, 'signup without Origin')
  if (!signup.success) return t.end()
  const confirm = await send(legacy, 'confirm', undefined, { ...data, confirmToken: lastEmail.confirmToken })
  t.equal(confirm.status, 202)
  for (const from of [undefined, 'null', origin, 'http://localhost:3000']) {
    const original = await send(legacy, 'login', from, data)
    t.equal(original.status, 202)
    if (original.success) t.deepEqual(Object.keys(session(original)).sort(), ['email', 'exp', 'iat'])
    const scoped = await send(auth, 'login', from, data)
    t.equal(scoped.status, 202)
    if (!scoped.success) continue
    const payload = session(scoped)
    t.equal(payload.aud, from === 'null' ? undefined : from, 'never trusts POST fields')
    t.equal(payload.authMethod, 'password')
  }
  t.end()
})

const challenges = [
  ['signup', 'confirm', 'confirmUrl', 'confirmToken', 201, 202],
  ['magic-request', 'magic-login', 'magicUrl', 'magicToken', 200, 200],
  ['change-password-request', 'change-password', 'changeUrl', 'changeToken', 200, 200]
]

tape('Auth: pending 5.0.0 links work after enabling audiences and cannot acquire an audience', async t => {
  const data = { email: 'pending@example.com', password: 'new-password' }
  for (const [start, finish, url, token, status, success] of challenges) {
    const issued = await send(legacy, start, origin, { ...data, [url]: origin + '/callback' })
    t.equal(issued.status, status, start)
    if (!issued.success) continue
    const redemption = { ...data, [token]: lastEmail[token], aud: origin, authMethod: 'google' }
    const result = await send(auth, finish, origin, redemption)
    t.equal(result.status, success, finish)
    if (result.success) t.equal(session(result).aud, undefined, 'unbound link stays unbound')
    t.notOk((await send(auth, finish, origin, redemption)).success, 'link cannot be reused')
  }
  t.end()
})

tape('Auth: callback forms without a matching origin get unscoped sessions', async t => {
  const data = { email: 'custom@example.com' }
  for (const magicUrl of [undefined, '/user/callback?x=1#done', 'myapp://login?x=1#done', 'https://other.example/cb?x=1#done']) {
    const issued = await send(auth, 'magic-request', origin, { ...data, magicUrl })
    t.equal(issued.status, 200)
    if (!issued.success) continue
    if (magicUrl) {
      const link = new URL(lastEmail.magicUrl, origin)
      t.ok(lastEmail.magicUrl.startsWith(magicUrl.split('?')[0]), 'preserves destination')
      t.equal(link.searchParams.get('x'), '1')
      t.equal(link.searchParams.get('magicToken'), lastEmail.magicToken)
      t.equal(link.hash, '#done')
    }
    const result = await send(auth, 'magic-login', origin, { ...data, magicToken: lastEmail.magicToken })
    t.equal(result.status, 200)
    if (result.success) t.equal(session(result).aud, undefined, 'no scoped JWT for a mismatched or unknown destination')
  }
  t.end()
})

tape('Auth: email callbacks escape paths without changing relative or native destinations', async t => {
  for (const path of ['https://app.example/cb', '../cb', 'myapp://login/cb']) {
    const magicUrl = path + ' "quoted"?x=1#done'
    const result = await send(legacy, 'magic-request', undefined, { email: 'quote@example.com', magicUrl })
    t.equal(result.status, 200)
    t.ok(lastEmail.magicUrl.startsWith(path + '%20%22quoted%22?'), 'serialized link path')
    const parsed = new URL(lastEmail.magicUrl, origin)
    t.equal(parsed.searchParams.get('magicToken'), lastEmail.magicToken)
    t.equal(parsed.hash, '#done')
  }
  t.end()
})

tape('Auth: links cannot be reissued with a different audience under the same code', async t => {
  const data = { email: 'rotate@example.com', password: 'new-password' }
  const local = 'http://localhost:3000'
  for (const [start, finish, url, token, status, success] of challenges.slice(1)) {
    const request = { ...data, [url]: local + '/cb' }
    t.equal((await send(auth, start, undefined, request)).status, status)
    const oldCode = lastEmail[token]
    t.equal((await send(auth, start, local, request)).status, status)
    t.notEqual(lastEmail[token], oldCode, 'new audience gets a fresh code')
    t.equal((await send(auth, finish, local, { ...data, [token]: oldCode })).status, 401)
    const result = await send(auth, finish, local, { ...data, [token]: lastEmail[token] })
    t.equal(result.status, success)
    if (result.success) t.equal(session(result).aud, local, 'scoped localhost link')
  }
  t.end()
})

tape('Auth: scoped link delivery and redemption stay on the issuing origin', async t => {
  const data = { email: 'links@example.com', password: 'new-password' }
  const other = 'https://example.com:8443'
  for (const [start, finish, url, token, status, success] of challenges) {
    const issued = await send(auth, start, origin, { ...data, [url]: origin + '/cb?x=1#attempt' })
    t.equal(issued.status, status, start)
    const link = new URL(lastEmail[url])
    t.equal(link.searchParams.get(token), lastEmail[token], 'link includes token')
    t.equal(link.hash, '#attempt', 'preserves fragment')
    const redemption = { ...data, [token]: lastEmail[token] }
    t.equal((await send(auth, finish, other, redemption)).status, 401, 'wrong audience rejected')
    t.equal((await send(auth, finish, undefined, redemption)).status, 401, 'cannot strip binding')
    t.equal((await send(auth, finish, origin, redemption)).status, success, 'correct audience')
  }
  t.end()
})

tape('Auth: reject unusable session configuration before serving requests', t => {
  const options = { publicKey, privateKey, dbUsers: db, sendEmail: () => {} }
  t.throws(() => Authentic({ ...options, privateKey: 'not a PEM key' }), /signing configuration/)
  t.throws(() => Authentic({ ...options, expiresIn: 'invalid' }), /signing configuration/)
  t.end()
})
