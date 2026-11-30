// Tests for the Provider class LTI methods
// Cvmcosta 2020

const jwt = require('jsonwebtoken')
const nock = require('nock')
const mongoose = require('mongoose')

const chai = require('chai')
const chaiAsPromised = require('chai-as-promised')
chai.use(chaiAsPromised)

const expect = chai.expect

// Valid complete token
const tokenValid = {
  exp: Math.floor(Date.now() / 1000) + (60 * 60),
  iss: 'http://localhost/moodle',
  aud: 'ClientId1',
  'https://purl.imsglobal.org/spec/lti/claim/deployment_id': '2',
  'https://purl.imsglobal.org/spec/lti/claim/target_link_uri': 'https://localhost',
  sub: '2',
  'https://purl.imsglobal.org/spec/lti/claim/lis': { person_sourcedid: '', course_section_sourcedid: '' },
  'https://purl.imsglobal.org/spec/lti/claim/roles': [
    'http://purl.imsglobal.org/vocab/lis/v2/institution/person#Administrator',
    'http://purl.imsglobal.org/vocab/lis/v2/membership#Instructor',
    'http://purl.imsglobal.org/vocab/lis/v2/system/person#Administrator'
  ],
  'https://purl.imsglobal.org/spec/lti/claim/context': {
    id: '3',
    label: 'Curso Teste',
    title: 'Curso Teste',
    type: [Array]
  },
  'https://purl.imsglobal.org/spec/lti/claim/resource_link': { title: 'teste local', id: '5' },
  'https://purl.imsglobal.org/spec/lti-bos/claim/basicoutcomesservice': {
    lis_result_sourcedid: '{"data":{"instanceid":"5","userid":"22","typeid":"2","launchid":932474241},"hash":"86f641f363947a7c5e8b0007f612f5dda68c3b7a708b9be0812b7132df5b4075"}',
    lis_outcome_service_url: 'https://alfa.educsaite.org/mod/lti/service.php'
  },
  given_name: 'Carlos',
  family_name: 'Vinícius',
  name: 'Carlos Vinícius',
  'https://purl.imsglobal.org/spec/lti/claim/ext': { user_username: 'cvmcosta10@hotmail.com', lms: 'moodle-2' },
  email: 'cvmcosta10@hotmail.com',
  'https://purl.imsglobal.org/spec/lti/claim/launch_presentation': {
    locale: 'pt_br',
    document_target: 'iframe',
    return_url: 'https://alfa.educsaite.org/mod/lti/return.php?course=3&launch_container=3&instanceid=5&sesskey=ejFUKvABeF'
  },
  'https://purl.imsglobal.org/spec/lti/claim/tool_platform': {
    family_code: 'moodle',
    version: '2019052000.02',
    guid: 'alfa.educsaite.org',
    name: 'educSaite',
    description: 'educSaite'
  },
  'https://purl.imsglobal.org/spec/lti/claim/version': '1.3.0',
  'https://purl.imsglobal.org/spec/lti/claim/message_type': 'LtiResourceLinkRequest',
  'https://purl.imsglobal.org/spec/lti/claim/custom': {
    resource: 'qualificacao_dos_processos_de_trabalho_na_ABS/EDUCSAITE/TRILHA_4/SAUDE_PESSOA_DEFICIENCIA_INFANCIA/EBOOK_2',
    system_setting_url: 'https://alfa.educsaite.org/mod/lti/services.php/tool/2/custom',
    context_setting_url: 'https://alfa.educsaite.org/mod/lti/services.php/CourseSection/3/bindings/tool/2/custom',
    link_setting_url: 'https://alfa.educsaite.org/mod/lti/services.php/links/{link_id}/custom'
  },
  'https://purl.imsglobal.org/spec/lti-ags/claim/endpoint': {
    scope: [Array],
    lineitems: 'https://alfa.educsaite.org/mod/lti/services.php/3/lineitems?type_id=2',
    lineitem: ''
  },
  'https://purl.imsglobal.org/spec/lti-nrps/claim/namesroleservice': {
    context_memberships_url: 'https://alfa.educsaite.org/mod/lti/services.php/CourseSection/3/bindings/2/memberships',
    service_versions: [Array]
  }
}

const signToken = (token, kid) => {
  const key = '-----BEGIN RSA PRIVATE KEY-----\n' +
  'MIICWgIBAAKBgFayUq/sZYvDX7gHZP1npuQQEZpluAaSb1wcdzGxWP9IKx/Qnezs\n' +
  'QcFWEsCOD+MoS9u7qWtfxQkcC4t62jj0iTpBxA7xcLcmGTL3WHKQ2E7+iUVam4BM\n' +
  'mbR2vr4y9cAaqlu+cjw0aMmXZwPDFq38kVDmpOd2VVh0SoAZz+d6F5uzAgMBAAEC\n' +
  'gYA8ZDOdQHrsBMiklOIQcyeaLmdUug6a5V6VN28AOp3YFhmUK+oWo+yaFK8zWsJO\n' +
  'Zj+RbQPzO98xHUwdeRKSIiWEk0MT0Y7GfOL61dRNoZty9v/Sf88xTm6djPMZg+LU\n' +
  'npQmBgKtjSBFWJAy0NMn3U892lr6iFfYe5OAMg6ARV6RQQJBAJ/KG2Ds4ig0dURH\n' +
  'UK6Smt76uCtI6HGsSSn58sz5kWmfytfsqj0DHA9ZQrJj/WXa6ex6FL4YIgZBtv/T\n' +
  'UZi/zikCQQCK5bOoAfVzYGb6d94LC4P5OtUN77xF92xbRxRwHyvVwXve9W8Qx0Jl\n' +
  '/tdgvds6AxMZszIqX/mw7B7eA8AM6N57AkBI1wXiCjoSH8+xH11NJzGIIfygZqzn\n' +
  'XKVBiFpBTCcYYipCgfUcuPUqngMEdQZHTyLBlOktuqyP85brSbZxjkX5AkBIKINI\n' +
  'EhRw5zE4iBNby5S5Yt4SimxWMO8jEG9GvHrqZsUylHEp10rgcB92S8vbfINsw5KZ\n' +
  'PxkZ1+FFV89rJYOHAkBsNl1+JXvUa6U5CsKwVzjoBmW+hvGBiuTYsxRbvjdLlsEn\n' +
  '8TMKXIcwoXmy5rqK3fQ9tDg7smgzC/MPJSiI7V+z\n' +
  '-----END RSA PRIVATE KEY-----'

  if (!kid) return jwt.sign(token, key, { algorithm: 'RS256', allowInsecureKeySizes: true })
  return jwt.sign(token, key, { algorithm: 'RS256', keyid: kid, allowInsecureKeySizes: true })
}

const lti = require('../dist/Provider/Provider')
const { escapeKeys, unescapeKeys } = require('../dist/Utils/EscapeKeys')

before(async function () {
  const chaiHttp = await import('chai-http')
  chai.use(chaiHttp.default)
  chai.request = chaiHttp.request
})

describe('Testing LTI 1.3 flow', function () {
  this.timeout(10000)

  it('Login route with missing parameters is expected to return 400 error', async () => {
    const url = lti.loginRoute()
    return chai.request.execute(lti.app).post(url).send({ iss: 'http://localhost/moodle' }).then(res => {
      expect(res).to.have.status(400)
      expect(res.body.details.message).to.equal('MISSING_LOGIN_PARAMETERS')
    })
  })

  it('Login route with unregistered platform is expected to return 400 error', async () => {
    const url = lti.loginRoute()
    return chai.request.execute(lti.app).post(url).send({ iss: 'https://unregisteredPlatform.com', login_hint: '2', target_link_uri: 'http://localhost:3000/' }).then(res => {
      expect(res).to.have.status(400)
      expect(res.body.details.message).to.equal('Unregistered Platform!')
    })
  })

  it('Login route POST request with registered platform is expected to redirect to authenticationEndpoint', async () => {
    const url = lti.loginRoute()
    nock('http://localhost/moodle').get(/\/AuthorizationUrl?.*/).reply(200)
    return chai.request.execute(lti.app).post(url).send({ iss: 'http://localhost/moodle', login_hint: '2', target_link_uri: 'http://localhost:3000/' }).then(res => {
      expect(res).to.redirectTo(/^http:\/\/localhost\/moodle\/AuthorizationUrl.*/)
      expect(res).to.have.status(200)
    })
  })

  it('Login route GET request with registered platform is expected to redirect to authenticationEndpoint', async () => {
    const url = lti.loginRoute()
    nock('http://localhost/moodle').get(/\/AuthorizationUrl?.*/).reply(200)
    return chai.request.execute(lti.app).get(url).query({ iss: 'http://localhost/moodle', login_hint: '2', target_link_uri: 'http://localhost:3000/' }).then(res => {
      expect(res).to.redirectTo(/^http:\/\/localhost\/moodle\/AuthorizationUrl.*/)
      expect(res).to.have.status(200)
    })
  })

  it('Keyset route GET request is expected to return valid keyset', async () => {
    const url = lti.keysetRoute()
    const plat = await lti.getPlatform('http://localhost/moodle', 'ClientId1')
    const kid = await plat.platformKid()
    return chai.request.execute(lti.app).get(url).then(res => {
      expect(res).to.have.status(200)
      const keyset = JSON.parse(res.text)
      const key = keyset.keys.find(key => {
        return key.kid === kid
      })
      expect(key).to.not.equal(undefined)
    })
  })

  it('MainApp route receiving no idToken is expected to redirect to the invalidtoken route', async () => {
    const url = lti.appRoute()
    return chai.request.execute(lti.app).post(url).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('Idtoken route is expected to have access to error message', async () => {
    const url = lti.appRoute()
    lti.onInvalidToken((req, res) => { res.status(401).send(res.locals.err) })

    return chai.request.execute(lti.app).post(url).then(res => {
      expect(res.statusCode).to.equal(401)
      expect(res.body).to.not.deep.equal({})
    })
  })
  it('Provider.whitelist expected to whitelist route to bypass Ltijs authentication protocol', async () => {
    expect(lti.whitelist('/whitelist1')).to.be.instanceOf(Array)
    lti.whitelist({ route: '/whitelist2', method: 'POST' })
    lti.whitelist({ route: /^\/whitelist3\/.*/, method: 'get' })
    expect(lti.whitelist().length).to.equal(3)
    lti.app.all('/whitelist1', (req, res) => {
      return res.sendStatus(200)
    })
    lti.app.all('/whitelist2', (req, res) => {
      return res.sendStatus(200)
    })
    lti.app.all('/whitelist3/a', (req, res) => {
      return res.sendStatus(200)
    })
    await chai.request.execute(lti.app).post('/whitelist1').then(res => {
      expect(res).to.have.status(200)
    })
    await chai.request.execute(lti.app).post('/whitelist2').then(res => {
      expect(res).to.have.status(200)
    })
    await chai.request.execute(lti.app).get('/whitelist2').then(res => {
      expect(res).not.to.have.status(200)
    })
    await chai.request.execute(lti.app).get('/whitelist3/a').then(res => {
      expect(res).to.have.status(200)
    })
    await chai.request.execute(lti.app).post('/whitelist3/a').then(res => {
      expect(res).not.to.have.status(200)
    })
  })
  it('BadPayload - Wrong aud claim. Expected to redirect to invalid token route', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.aud = 'WRONG_CLIENTID'
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('BadPayload - Wrong multiple aud claim. Expected to redirect to invalid token route', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.aud = ['WRONG_CLIENTID', 'ClientId2']
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('BadPayload - Multiple aud claim, wrong azp claim. Expected to redirect to invalid token route', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.aud = ['ClientId1', 'ClientId2']
    token.azp = 'ClientId2'
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  // IMS Certification tests
  it('BadPayload - No KID sent in JWT header. Expected to redirect to invalid token route', async () => {
    const payload = signToken(tokenValid)
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('BadPayload - Incorrect KID in JWT header. Expected to redirect to invalid token route', async () => {
    const payload = signToken(tokenValid, 'WRONGKID')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('BadPayload - Wrong LTI Version. Expected to redirect to invalid token route', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    token['https://purl.imsglobal.org/spec/lti/claim/version'] = '2.3'
    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('BadPayload - No LTI Version. Expected to redirect to invalid token route', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    delete token['https://purl.imsglobal.org/spec/lti/claim/version']
    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('BadPayload - Invalid LTI message. Expected to redirect to invalid token route', async () => {
    const payload = {
      name: 'badltilaunch'
    }
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('BadPayload - Missing LTI Claims. Expected to redirect to invalid token route', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    delete token['https://purl.imsglobal.org/spec/lti/claim/message_type']
    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('BadPayload - Timestamps Incorrect. Expected to redirect to invalid token route', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    token.iat = 11111
    token.exp = 22222
    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('BadPayload - Messsage Type Claim Missing. Expected to redirect to invalid token route', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    delete token['https://purl.imsglobal.org/spec/lti/claim/message_type']
    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('BadPayload - Role Claim Missing. Expected to redirect to invalid token route', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    delete token['https://purl.imsglobal.org/spec/lti/claim/roles']
    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('BadPayload - Deployment Id Claim Missing. Expected to redirect to invalid token route', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    delete token['https://purl.imsglobal.org/spec/lti/claim/deployment_id']
    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('BadPayload - Resource Link Id Claim Missing. Expected to redirect to invalid token route', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    delete token['https://purl.imsglobal.org/spec/lti/claim/resource_link'].id
    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('BadPayload - User Claim Missing. Expected to redirect to invalid token route', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    delete token.sub
    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;']).then(res => {
      expect(res.statusCode).to.equal(401)
    })
  })
  it('ValidPayload. Expected to return status 200', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)

    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;', 'ltiaHR0cDovL2xvY2FsaG9zdC9tb29kbGVDbGllbnRJZDEy=s%3A2.ZezwPKtv3Uibp4A%2F6cN0UzbIQlhA%2BTAKvbtN%2FvgGaCI; Path=/; HttpOnly; SameSite=None']).then(res => {
      expect(res).to.have.status(200)
    })
  })
  it('ValidPayload with multiple aud claims. Expected to return status 200', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.aud = ['ClientId1', 'ClientId2', 'ClientId3']
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)

    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;', 'ltiaHR0cDovL2xvY2FsaG9zdC9tb29kbGVDbGllbnRJZDEy=s%3A2.ZezwPKtv3Uibp4A%2F6cN0UzbIQlhA%2BTAKvbtN%2FvgGaCI; Path=/; HttpOnly; SameSite=None']).then(res => {
      expect(res).to.have.status(200)
    })
  })
  it('ValidPayload. Expected Provider.redirect to redirect to desired route', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)

    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    lti.onConnect((token, req, res) => {
      lti.redirect(res, '/finalRoute', { newResource: true })
    })

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;', 'ltiaHR0cDovL2xvY2FsaG9zdC9tb29kbGVDbGllbnRJZDEy=s%3A2.ZezwPKtv3Uibp4A%2F6cN0UzbIQlhA%2BTAKvbtN%2FvgGaCI; Path=/; HttpOnly; SameSite=None']).then(res => {
      expect(res.res.req.path.includes('ltik')).to.equal(true)
      expect(res).to.redirectTo(/\/finalRoute/)
    })
  })
  it('ValidPayload. Expected token to contain platformId', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)

    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    lti.onConnect((token, req, res) => {
      return res.send(token.platformId)
    })

    nock('http://localhost/moodle').get('/keyset').reply(200, {
      keys: [
        { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
      ]
    })
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;', 'ltiaHR0cDovL2xvY2FsaG9zdC9tb29kbGVDbGllbnRJZDEy=s%3A2.ZezwPKtv3Uibp4A%2F6cN0UzbIQlhA%2BTAKvbtN%2FvgGaCI; Path=/; HttpOnly; SameSite=None']).then(async res => {
      const platform = await lti.getPlatform(tokenValid.iss, tokenValid.aud)
      const platformId = await platform.platformId()
      return expect(res.text).to.equal(platformId)
    })
  })
})

describe('Testing storage of claim keys MongoDB does not allow', function () {
  this.timeout(10000)

  const keysetReply = {
    keys: [
      { kty: 'RSA', e: 'AQAB', kid: '123456', n: 'VrJSr-xli8NfuAdk_Wem5BARmmW4BpJvXBx3MbFY_0grH9Cd7OxBwVYSwI4P4yhL27upa1_FCRwLi3raOPSJOkHEDvFwtyYZMvdYcpDYTv6JRVqbgEyZtHa-vjL1wBqqW75yPDRoyZdnA8MWrfyRUOak53ZVWHRKgBnP53oXm7M' }
    ]
  }

  // AGS endpoint claim as sent by Agilix Buzz, with a vendor extension key containing dots
  const agilixEndpoint = {
    scope: ['https://purl.imsglobal.org/spec/lti-ags/scope/score'],
    lineitem: 'https://api.agilixbuzz.com/lti/ags/lineitems/1',
    'https://api.agilixbuzz.com/lti-ags/progress': 'https://api.agilixbuzz.com/lti/ags/progress/1'
  }

  const dottedCustom = {
    'course.section': 'A.1',
    $x: 'dollar',
    'a$.b': 'mid-dollar',
    nested: { 'a.b': { $y: 'deep.value' } },
    list: [{ 'c.d': 1 }, 'plain.string', [{ $z: 2 }]]
  }

  it('ValidPayload with dotted and $-prefixed claim keys. Expected to launch and return the original keys', async () => {
    const token = JSON.parse(JSON.stringify(tokenValid))
    token.nonce = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    token['https://purl.imsglobal.org/spec/lti-ags/claim/endpoint'] = agilixEndpoint
    token['https://purl.imsglobal.org/spec/lti/claim/custom'] = dottedCustom
    token['https://purl.imsglobal.org/spec/lti/claim/tool_platform'] = { guid: 'buzz', 'ext.version': '1.0' }

    const payload = signToken(token, '123456')
    const state = encodeURIComponent([...Array(25)].map(_ => (Math.random() * 36 | 0).toString(36)).join``)
    const url = await lti.appRoute()

    lti.onConnect((token, req, res) => {
      return res.send({ endpoint: token.platformContext.endpoint, custom: token.platformContext.custom, platformInfo: token.platformInfo })
    })

    nock('http://localhost/moodle').get('/keyset').reply(200, keysetReply)
    return chai.request.execute(lti.app).post(url).type('json').send({ id_token: payload, state }).set('Cookie', ['state' + state + '=s%3Ahttp%3A%2F%2Flocalhost%2Fmoodle.fsJogjTuxtbJwvJcuG4esveQAlih67sfEltuwRM6MX0; Path=/; HttpOnly;', 'ltiaHR0cDovL2xvY2FsaG9zdC9tb29kbGVDbGllbnRJZDEy=s%3A2.ZezwPKtv3Uibp4A%2F6cN0UzbIQlhA%2BTAKvbtN%2FvgGaCI; Path=/; HttpOnly; SameSite=None']).then(res => {
      expect(res).to.have.status(200)
      expect(res.body.endpoint).to.deep.equal(agilixEndpoint)
      expect(res.body.custom).to.deep.equal(dottedCustom)
      expect(res.body.platformInfo).to.deep.equal({ guid: 'buzz', 'ext.version': '1.0' })
    })
  })

  it('Database.Replace and Database.Get expected to round trip dotted and $-prefixed keys without changing values', async () => {
    const query = { contextId: 'escape-roundtrip', user: 'escape-user' }
    const item = { ...query, endpoint: agilixEndpoint, custom: dottedCustom }
    await lti.Database.Replace(false, 'contexttoken', query, item)

    const raw = await mongoose.model('contexttoken').collection.findOne(query)
    expect(raw.endpoint).to.have.property('https://api\uFF0Eagilixbuzz\uFF0Ecom/lti-ags/progress', agilixEndpoint['https://api.agilixbuzz.com/lti-ags/progress'])
    expect(raw.custom).to.have.property('\uFF04x', 'dollar')
    expect(raw.custom).to.have.property('a$\uFF0Eb', 'mid-dollar')

    const result = await lti.Database.Get(false, 'contexttoken', query)
    expect(result).to.have.length(1)
    expect(result[0].endpoint).to.deep.equal(agilixEndpoint)
    expect(result[0].custom).to.deep.equal(dottedCustom)
    expect(result[0].contextId).to.equal(query.contextId)
  })

  it('Database.Modify expected to escape nested keys of the modified value', async () => {
    const query = { contextId: 'escape-roundtrip', user: 'escape-user' }
    await lti.Database.Modify(false, 'contexttoken', query, { custom: { 'e.f': 'g.h' } })
    const result = await lti.Database.Get(false, 'contexttoken', query)
    expect(result[0].custom).to.deep.equal({ 'e.f': 'g.h' })
    expect(result[0].endpoint).to.deep.equal(agilixEndpoint)
  })

  it('Database.Modify expected to pass update operators through untouched', async () => {
    const query = { platformUrl: 'escape-operator-platform', clientId: 'escape-operator-client' }
    await lti.Database.Replace(false, 'platform', query, { ...query, authConfig: { method: 'RSA_KEY', key: 'old' } })
    await lti.Database.Modify(false, 'platform', query, { $set: { 'authConfig.key': 'new' } })

    const raw = await mongoose.model('platform').collection.findOne(query)
    expect(raw.authConfig).to.deep.equal({ method: 'RSA_KEY', key: 'new' })
    expect(Object.keys(raw).some(k => k.includes('\uFF0E'))).to.equal(false)
    await lti.Database.Delete('platform', query)
  })

  it('escapeKeys and unescapeKeys expected to keep a __proto__ key as an own property', () => {
    const item = JSON.parse('{"custom":{"__proto__":{"vendorFlag":true},"a.b":1}}')
    for (const mapped of [escapeKeys(item), unescapeKeys(item)]) {
      expect(Object.getPrototypeOf(mapped.custom)).to.equal(Object.prototype)
      expect(mapped.custom.vendorFlag).to.equal(undefined)
      expect(Object.prototype.hasOwnProperty.call(mapped.custom, '__proto__')).to.equal(true)
      expect(Object.getOwnPropertyDescriptor(mapped.custom, '__proto__').value).to.deep.equal({ vendorFlag: true })
    }
    expect(escapeKeys(item).custom).to.have.own.property('a\uFF0Eb', 1)
  })

  it('Database.Replace and Database.Get expected to not turn a __proto__ key into a prototype', async () => {
    const query = { contextId: 'escape-proto', user: 'escape-user' }
    const custom = JSON.parse('{"__proto__":{"vendorFlag":true},"a.b":1}')
    await lti.Database.Replace(false, 'contexttoken', query, { ...query, custom })

    // Mongoose itself drops '__proto__' keys on save, so only the prototype and the other keys can be checked
    const raw = await mongoose.model('contexttoken').collection.findOne(query)
    expect(raw.custom).to.not.have.own.property('vendorFlag')
    const result = await lti.Database.Get(false, 'contexttoken', query)
    const stored = result[0].custom
    expect(Object.getPrototypeOf(stored)).to.equal(Object.prototype)
    expect(stored.vendorFlag).to.equal(undefined)
    expect(stored['a.b']).to.equal(1)
  })

  it('Database.Get expected to return keys of documents written before escaping unchanged', async () => {
    const query = { contextId: 'escape-legacy', user: 'escape-user' }
    const legacyCustom = { 'percent%2Ekey': 'a%20b', 'odd key!': 'x', 'mid$dollar': 'y', nested: { '%24z': 1 } }
    await mongoose.model('contexttoken').collection.insertOne({ ...query, custom: legacyCustom })

    const result = await lti.Database.Get(false, 'contexttoken', query)
    expect(result[0].custom).to.deep.equal(legacyCustom)
  })
})
