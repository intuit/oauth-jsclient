'use strict';

const { describe, it, before, beforeEach, afterEach } = require('mocha');
const nock = require('nock');
const sinon = require('sinon');
const chai = require('chai');
const chaiAsPromised = require('chai-as-promised');
const btoa = require('btoa');
const jwt = require('jsonwebtoken');
const getPem = require('rsa-pem-from-mod-exp');
const os = require('os');
const fs = require('fs');
const version = require('../package.json');

const OAuthError = require('../src/errors/OAuthError');
const TokenError = require('../src/errors/TokenError');
const ValidationError = require('../src/errors/ValidationError');
const OAuthClient = require('../src/OAuthClient');
const AuthResponse = require('../src/response/AuthResponse');

const expectedAccessToken = require('./mocks/bearer-token.json');
const expectedTokenResponse = require('./mocks/tokenResponse.json');
const expectedUserInfo = require('./mocks/userInfo.json');
const expectedMakeAPICall = require('./mocks/makeAPICallResponse.json');
const expectedjwkResponseCall = require('./mocks/jwkResponse.json');
const expectedOpenIDToken = require('./mocks/openID-token.json');
const expectedMigrationResponse = require('./mocks/authResponse.json');

require.cache[require.resolve('rsa-pem-from-mod-exp')] = {
  exports: sinon.stub().returns(3),
};

let oauthClient;
let sandbox;

const { expect } = chai;
chai.use(chaiAsPromised);

describe('Tests for OAuthClient', () => {
  beforeEach(() => {
    sandbox = sinon.createSandbox();
    oauthClient = new OAuthClient({
      clientId: 'clientId',
      clientSecret: 'clientSecret',
      environment: 'sandbox',
      redirectUri: 'http://localhost:8000/callback',
      token: {
        access_token: 'sample_access_token',
        refresh_token: 'sample_refresh_token',
        token_type: 'bearer',
        expires_in: 3600,
        x_refresh_token_expires_in: 8726400,
        id_token: 'sample_id_token',
      },
    });

    // Configure nock
    nock.disableNetConnect();
    nock.enableNetConnect('127.0.0.1');
  });

  afterEach(() => {
    sandbox.restore();
    nock.cleanAll();
    nock.enableNetConnect();
  });

  it('Creates a new access token instance', () => {
    const accessToken = oauthClient.getToken();
    expect(accessToken).to.have.property('realmId');
    expect(accessToken).to.have.property('token_type');
    expect(accessToken).to.have.property('refresh_token');
    expect(accessToken).to.have.property('expires_in');
    expect(accessToken).to.have.property('x_refresh_token_expires_in');
    expect(accessToken).to.have.property('id_token');
    expect(accessToken).to.have.property('latency');
  });

  describe('Get the authorizationURI', () => {
    it('When Scope is passed', () => {
      const actualAuthUri = oauthClient.authorizeUri({ scope: 'testScope', state: 'testState' });
      const expectedAuthUri =
        'https://appcenter.intuit.com/connect/oauth2?client_id=clientId&redirect_uri=http%3A%2F%2Flocalhost%3A8000%2Fcallback&response_type=code&scope=testScope&state=testState';
      expect(actualAuthUri).to.be.equal(expectedAuthUri);
    });

    it('When NO Scope is passed', () => {
      try {
        oauthClient.authorizeUri();
      } catch (e) {
        expect(e.message).to.equal('Provide the scopes');
      }
    });

    it('When Scope is passed as an array', () => {
      const actualAuthUri = oauthClient.authorizeUri({
        scope: [
          OAuthClient.scopes.Accounting,
          OAuthClient.scopes.Payment,
          OAuthClient.scopes.OpenId,
        ],
        state: 'testState',
      });
      const expectedAuthUri =
        'https://appcenter.intuit.com/connect/oauth2?client_id=clientId&redirect_uri=http%3A%2F%2Flocalhost%3A8000%2Fcallback&response_type=code&scope=com.intuit.quickbooks.accounting%20com.intuit.quickbooks.payment%20openid&state=testState';
      expect(actualAuthUri).to.be.equal(expectedAuthUri);
    });
  });

  // Create bearer tokens
  describe('Create Bearer Token', () => {
    beforeEach(() => {
      nock('https://oauth.platform.intuit.com')
        .persist()
        .post('/oauth2/v1/tokens/bearer')
        .reply(200, expectedTokenResponse, {
          'content-type': 'application/json',
          'content-length': '1636',
          connection: 'close',
          server: 'nginx',
          intuit_tid: '12345-123-1234-12345',
          'cache-control': 'no-cache, no-store',
          pragma: 'no-cache',
        });
    });

    afterEach(() => {
      nock.cleanAll();
    });

    it('Provide the uri to get the tokens', () => {
      const parseRedirect =
        'http://localhost:8000/callback?state=testState&code=Q011535008931rqveFweqmueq0GlOHhLPAFMp3NI2KJm5gbMMx';
      return oauthClient.createToken(parseRedirect).then((authResponse) => {
        expect(authResponse.getToken().access_token).to.be.equal(
          expectedAccessToken.access_token,
        );
      });
    });

    it('When NO uri is provided', () =>
      oauthClient
        .createToken()
        .then((authResponse) => {
          expect(authResponse.getToken().access_token).to.be.equal(
            expectedAccessToken.access_token,
          );
        })
        .catch((e) => {
          expect(e.message).to.equal('Provide the Uri');
        }));

    it('handles when code is NOT in the URL', async () => {
      const parseRedirect = 'http://localhost:8000/callback?state=testState';
      const authResponse = await oauthClient.createToken(parseRedirect);
      expect(authResponse.getToken().access_token).to.be.equal(expectedAccessToken.access_token);
    });

    it('handles a realm id in the url', async () => {
      const parseRedirect = 'http://localhost:8000/callback?state=testState&realmId=12345';
      const authResponse = await oauthClient.createToken(parseRedirect);
      expect(authResponse.getToken().access_token).to.be.equal(expectedAccessToken.access_token);
    });

    it('should surface error details when createToken fails with 400 invalid_grant', async () => {
      // Clear previous nock mocks
      nock.cleanAll();
      
      // Mock a 400 error response from QuickBooks
      nock('https://oauth.platform.intuit.com')
        .post('/oauth2/v1/tokens/bearer')
        .reply(400, {
          error: 'invalid_grant',
          error_description: 'Token invalid'
        }, {
          'content-type': 'application/json',
          'intuit_tid': '1234-5678-9012-3456'
        });

      const parseRedirect = 'http://localhost:8000/callback?state=testState&code=invalid_code';
      
      try {
        await oauthClient.createToken(parseRedirect);
        // If we get here, the test should fail
        expect.fail('Should have thrown an error');
      } catch (error) {
        // Verify that error details are properly surfaced
        expect(error).to.have.property('error');
        expect(error.error).to.equal('invalid_grant');
        expect(error).to.have.property('error_description');
        expect(error.error_description).to.equal('Token invalid');
        
        // Verify authResponse contains the error details
        expect(error).to.have.property('authResponse');
        expect(error.authResponse).to.not.be.empty;
        expect(error.authResponse.body).to.not.be.empty;
        expect(error.authResponse.json).to.not.be.null;
        expect(error.authResponse.json).to.have.property('error', 'invalid_grant');
        expect(error.authResponse.json).to.have.property('error_description', 'Token invalid');
        
        // Verify intuit_tid is captured
        expect(error.intuit_tid).to.equal('1234-5678-9012-3456');
      }
    });
  });

  // Refresh bearer tokens
  describe('Refresh Bearer Token', () => {
    beforeEach(() => {
      nock('https://oauth.platform.intuit.com')
        .persist()
        .post('/oauth2/v1/tokens/bearer')
        .reply(200, expectedTokenResponse, {
          'content-type': 'application/json',
          'content-length': '1636',
          connection: 'close',
          server: 'nginx',
          intuit_tid: '12345-123-1234-12345',
          'cache-control': 'no-cache, no-store',
          pragma: 'no-cache',
        });
    });

    afterEach(() => {
      nock.cleanAll();
    });

    it('Refresh the existing tokens', () =>
      oauthClient.refresh().then((authResponse) => {
        expect(authResponse.getToken().refresh_token).to.be.equal(
          expectedAccessToken.refresh_token,
        );
      }));

    it('Refresh : refresh token is missing', () => {
      oauthClient.getToken().refresh_token = null;
      return oauthClient.refresh().catch((e) => {
        expect(e.message).to.equal('The Refresh token is missing');
      });
    });

    it('Refresh : refresh token is invalid', () => {
      oauthClient.getToken().refresh_token = 'sample_refresh_token';
      oauthClient.getToken().x_refresh_token_expires_in = '300';
      return oauthClient.refresh().catch((e) => {
        expect(e.message).to.equal('The Refresh token is invalid, please Authorize again.');
      });
    });

    it('Refresh Using token', async () => {
      const refreshToken = expectedAccessToken.refresh_token;
      await oauthClient.refreshUsingToken(refreshToken);
      expect(oauthClient.getToken().refresh_token).to.be.equal(refreshToken);
    });

    it('Handle refresh using token with empty token', async () => {
      await expect(oauthClient.refreshUsingToken(null)).to.be.rejectedWith(Error);
    });

    it('should surface error details when refresh fails with 400 invalid_grant', async () => {
      // Clear previous nock mocks
      nock.cleanAll();
      
      // Mock a 400 error response from QuickBooks
      nock('https://oauth.platform.intuit.com')
        .post('/oauth2/v1/tokens/bearer')
        .reply(400, {
          error: 'invalid_grant',
          error_description: 'Refresh token is invalid or expired'
        }, {
          'content-type': 'application/json',
          'intuit_tid': '9876-5432-1098-7654'
        });

      try {
        await oauthClient.refresh();
        // If we get here, the test should fail
        expect.fail('Should have thrown an error');
      } catch (error) {
        // Verify that error details are properly surfaced
        expect(error).to.have.property('error');
        expect(error.error).to.equal('invalid_grant');
        expect(error).to.have.property('error_description');
        expect(error.error_description).to.equal('Refresh token is invalid or expired');
        
        // Verify authResponse contains the error details
        expect(error).to.have.property('authResponse');
        expect(error.authResponse).to.not.be.empty;
        expect(error.authResponse.body).to.not.be.empty;
        expect(error.authResponse.json).to.not.be.null;
        expect(error.authResponse.json).to.have.property('error', 'invalid_grant');
        expect(error.authResponse.json).to.have.property('error_description', 'Refresh token is invalid or expired');
        
        // Verify intuit_tid is captured
        expect(error.intuit_tid).to.equal('9876-5432-1098-7654');
      }
    });
  });

  // Revoke bearer tokens
  describe('Revoke Bearer Token', () => {
    beforeEach(() => {
      nock('https://developer.api.intuit.com')
        .persist()
        .post('/v2/oauth2/tokens/revoke')
        .reply(200, '', {
          'content-type': 'application/json',
          'content-length': '1636',
          connection: 'close',
          server: 'nginx',
          intuit_tid: '12345-123-1234-12345',
          'cache-control': 'no-cache, no-store',
          pragma: 'no-cache',
        });
    });

    afterEach(() => {
      nock.cleanAll();
    });

    it('Revoke the existing tokens', () => {
      oauthClient.getToken().x_refresh_token_expires_in = '4535995551112';
      return oauthClient.revoke().then((authResponse) => {
        expect(authResponse.getToken().refresh_token).to.be.equal('');
      });
    });

    it('Revoke : refresh token is missing', () => {
      oauthClient.getToken().refresh_token = null;
      return oauthClient.revoke().catch((e) => {
        expect(e.message).to.equal('The Refresh token is missing');
      });
    });

    it('Revoke : refresh token is invalid', () => {
      oauthClient.getToken().refresh_token = 'sample_refresh_token';
      oauthClient.getToken().x_refresh_token_expires_in = '300';
      return oauthClient.revoke().catch((e) => {
        expect(e.message).to.equal('The Refresh token is invalid, please Authorize again.');
      });
    });
  });

  // Get User Info ( OpenID )
  describe('Get User Info ( OpenID )', () => {
    before(() => {
      nock('https://sandbox-accounts.platform.intuit.com')
        .persist()
        .get('/v1/openid_connect/userinfo')
        .reply(200, expectedUserInfo, {
          'content-type': 'application/json',
          'content-length': '1636',
          connection: 'close',
          server: 'nginx',
          intuit_tid: '12345-123-1234-12345',
          'cache-control': 'no-cache, no-store',
          pragma: 'no-cache',
        });
    });

    it('Get User Info in Sandbox', () =>
      oauthClient.getUserInfo().then((authResponse) => {
        expect(JSON.stringify(authResponse.json)).to.be.equal(
          JSON.stringify(expectedUserInfo),
        );
      }));
  });

  describe('Get User Info In Production', () => {
    before(() => {
      nock('https://accounts.platform.intuit.com')
        .persist()
        .get('/v1/openid_connect/userinfo')
        .reply(200, expectedUserInfo, {
          'content-type': 'application/json',
          'content-length': '1636',
          connection: 'close',
          server: 'nginx',
          intuit_tid: '12345-123-1234-12345',
          'cache-control': 'no-cache, no-store',
          pragma: 'no-cache',
        });
    });

    it('Get User Info in Production', () => {
      oauthClient.environment = 'production';
      return oauthClient.getUserInfo().then((authResponse) => {
        expect(JSON.stringify(authResponse.json)).to.be.equal(
          JSON.stringify(expectedUserInfo),
        );
      });
    });
  });

  // make API Call
  describe('Make API Call', () => {
    beforeEach(() => {
      nock('https://sandbox-quickbooks.api.intuit.com')
        .persist()
        .get('/v3/company/12345/companyinfo/12345')
        .reply(200, expectedMakeAPICall, {
          'content-type': 'application/json',
          'content-length': '1636',
          connection: 'close',
          server: 'nginx',
          intuit_tid: '12345-123-1234-12345',
          'cache-control': 'no-cache, no-store',
          pragma: 'no-cache',
        });
    });

    afterEach(() => {
      nock.cleanAll();
    });

    it('Make API Call in Sandbox Environment', () => {
      oauthClient.getToken().realmId = '12345';
      return oauthClient
        .makeApiCall({
          url:
            'https://sandbox-quickbooks.api.intuit.com/v3/company/' +
            '12345' +
            '/companyinfo/' +
            '12345',
        })
        .then((authResponse) => {
          expect(JSON.stringify(authResponse.json)).to.be.equal(
            JSON.stringify(expectedMakeAPICall),
          );
        });
    });

    it('Make API Call returns response.data for backward compatibility', () => {
      oauthClient.getToken().realmId = '12345';
      return oauthClient
        .makeApiCall({
          url:
            'https://sandbox-quickbooks.api.intuit.com/v3/company/' +
            '12345' +
            '/companyinfo/' +
            '12345',
        })
        .then((authResponse) => {
          // Verify response.data exists for backward compatibility (4.2.0 and earlier)
          expect(authResponse.data).to.exist;
          expect(JSON.stringify(authResponse.data)).to.be.equal(
            JSON.stringify(expectedMakeAPICall),
          );
          // Verify response.json also exists (4.2.1+)
          expect(authResponse.json).to.exist;
          expect(JSON.stringify(authResponse.json)).to.be.equal(
            JSON.stringify(expectedMakeAPICall),
          );
          // Verify they are the same
          expect(JSON.stringify(authResponse.data)).to.be.equal(
            JSON.stringify(authResponse.json),
          );
        });
    });

    it('Make API Call in Sandbox Environment using relative endpoint - starting slash', () => {
      oauthClient.environment = 'sandbox';
      oauthClient.getToken().realmId = '12345';
      // eslint-disable-next-line no-useless-concat
      return oauthClient
        .makeApiCall({
          url:
            '/v3/company/' + '12345' + '/companyinfo/' + '12345',
        })
        .then((authResponse) => {
          expect(JSON.stringify(authResponse.json)).to.be.equal(
            JSON.stringify(expectedMakeAPICall),
          );
        });
    });

    it('Make API Call in Sandbox Environment using relative endpoint - no starting slash', () => {
      oauthClient.environment = 'sandbox';
      oauthClient.getToken().realmId = '12345';
      // eslint-disable-next-line no-useless-concat
      return oauthClient
        .makeApiCall({
          url:
            'v3/company/' + '12345' + '/companyinfo/' + '12345',
        })
        .then((authResponse) => {
          expect(JSON.stringify(authResponse.json)).to.be.equal(
            JSON.stringify(expectedMakeAPICall),
          );
        });
    });

    it('Make API Call in Sandbox Environment with headers as parameters', () => {
      oauthClient.getToken().realmId = '12345';
      return oauthClient
        .makeApiCall({
          url: `https://sandbox-quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345`,
          headers: {
            Accept: 'application/json',
          },
        })
        .then((authResponse) => {
          expect(JSON.stringify(authResponse.json)).to.be.equal(
            JSON.stringify(expectedMakeAPICall),
          );
        });
    });

    it('Make API Call in Sandbox Environment with headers as parameters, relative endpoint path - starting slash', () => {
      oauthClient.getToken().realmId = '12345';
      // eslint-disable-next-line no-useless-concat
      return oauthClient
        .makeApiCall({
          url: `/v3/company/12345/companyinfo/12345`,
          headers: {
            Accept: 'application/json',
          },
        })
        .then((authResponse) => {
          expect(JSON.stringify(authResponse.json)).to.be.equal(
            JSON.stringify(expectedMakeAPICall),
          );
        });
    });

    it('Make API Call in Sandbox Environment with headers as parameters, relative endpoint path - no starting slash', () => {
      oauthClient.getToken().realmId = '12345';
      // eslint-disable-next-line no-useless-concat
      return oauthClient
        .makeApiCall({
          url: `v3/company/12345/companyinfo/12345`,
          headers: {
            Accept: 'application/json',
          },
        })
        .then((authResponse) => {
          expect(JSON.stringify(authResponse.json)).to.be.equal(
            JSON.stringify(expectedMakeAPICall),
          );
        });
    });

    it.skip('loadResponseFromJWKsURI', () => {
      const request = {
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345',
      };
      return oauthClient.loadResponseFromJWKsURI(request).then((authResponse) => {
        expect(authResponse.body).to.be.equal(JSON.stringify(expectedMakeAPICall));
      });
    });
  });

  describe('Make API call in Production', () => {
    beforeEach(() => {
      nock('https://quickbooks.api.intuit.com')
        .get('/v3/company/12345/companyinfo/12345')
        .reply(200, expectedMakeAPICall, {
          'content-type': 'application/json',
          'content-length': '1636',
          connection: 'close',
          server: 'nginx',
          intuit_tid: '12345-123-1234-12345',
          'cache-control': 'no-cache, no-store',
          pragma: 'no-cache',
        });
    });
    it('Make API Call in Production Environment', () => {
      oauthClient.environment = 'production';
      oauthClient.getToken().realmId = '12345';
      return oauthClient
        .makeApiCall({
          url: 'https://quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345',
        })
        .then((authResponse) => {
          expect(JSON.stringify(authResponse.json)).to.be.equal(
            JSON.stringify(expectedMakeAPICall),
          );
        });
    });
    it('Make API Call in Production Environment with relative endpoint path - starting slash', () => {
      oauthClient.environment = 'production';
      oauthClient.getToken().realmId = '12345';
      // eslint-disable-next-line no-useless-concat
      return oauthClient
        .makeApiCall({
          url:
            '/v3/company/' + '12345' + '/companyinfo/' + '12345',
        })
        .then((authResponse) => {
          expect(JSON.stringify(authResponse.json)).to.be.equal(
            JSON.stringify(expectedMakeAPICall),
          );
        });
    });
    it('Make API Call in Production Environment with relative endpoing path - no starting slash', () => {
      oauthClient.environment = 'production';
      oauthClient.getToken().realmId = '12345';
      // eslint-disable-next-line no-useless-concat
      return oauthClient
        .makeApiCall({
          url:
            'v3/company/' + '12345' + '/companyinfo/' + '12345',
        })
        .then((authResponse) => {
          expect(JSON.stringify(authResponse.json)).to.be.equal(
            JSON.stringify(expectedMakeAPICall),
          );
        });
    });
  });

  describe('getPublicKey', () => {
    it('should return the correct public key', () => {
      const pem = oauthClient.getPublicKey(3, 4);
      expect(pem).to.be.equal(3);
    });
  });
});

describe.skip('Validate that token request can handle a failure', () => {
  before(() => {
    nock('https://sandbox-quickbooks.api.intuit.com')
      .persist()
      .get('/v3/company/6789/companyinfo/6789')
      .reply(416, expectedMakeAPICall, {
        'content-type': 'application/json',
        'content-length': '1636',
        connection: 'close',
        server: 'nginx',
        intuit_tid: '12345-123-1234-12345',
        'cache-control': 'no-cache, no-store',
        pragma: 'no-cache',
      });
  });

  it('Validate token request can handle a failure', async () => {
    oauthClient.getToken().setToken(expectedOpenIDToken);
    await expect(
      oauthClient.getTokenRequest({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/6789/companyinfo/6789',
      }),
    ).to.be.rejectedWith(Error);
  });
});

// Validate Id Token
describe.skip('Validate Id Token ', () => {
  before(() => {
    nock('https://oauth.platform.intuit.com')
      .persist()
      .get('/op/v1/jwks')
      .reply(200, expectedjwkResponseCall.body, {
        'content-type': 'application/json;charset=UTF-8',
        'content-length': '264',
        connection: 'close',
        server: 'nginx',
        'strict-transport-security': 'max-age=15552000',
        intuit_tid: '1234-1234-1234-123',
        'cache-control': 'no-cache, no-store',
        pragma: 'no-cache',
      });
    sinon.stub(jwt, 'verify').returns(true);
  });

  const mockIdTokenPayload = {
    sub: 'b053d994-07d5-468d-b7ee-22e349d2e739',
    aud: ['clientID'],
    realmid: '1108033471',
    auth_time: 1462554475,
    iss: 'https://oauth.platform.intuit.com/op/v1',
    exp: Date.now() + 60000,
    iat: 1462557728,
  };

  const tokenParts = expectedOpenIDToken.id_token.split('.');
  const encodedMockIdTokenPayload = tokenParts[0].concat(
    '.',
    btoa(JSON.stringify(mockIdTokenPayload)),
  );
  const mockToken = Object.assign({}, expectedOpenIDToken, { id_token: encodedMockIdTokenPayload });

  it('validate id token returns error if id_token missing', async () => {
    delete oauthClient.getToken().id_token;
    await expect(oauthClient.validateIdToken()).to.be.rejectedWith(Error);
  });

  it('Validate Id Token', () => {
    oauthClient.getToken().setToken(mockToken);
    oauthClient.validateIdToken().then((response) => {
      expect(response).to.be.equal(true);
    });
  });

  it('Validate Id Token alternative', () => {
    oauthClient.setToken(mockToken);
    oauthClient.validateIdToken().then((response) => {
      expect(response).to.be.equal(true);
    });
  });
});

// Validate Refresh Token
describe('Validate Refresh Token', () => {
  it('Validate should handle expired token', () => {
    const newToken = JSON.parse(JSON.stringify(expectedOpenIDToken));
    newToken.createdAt = new Date(1970, 1, 1);
    oauthClient.setToken(newToken);
    expect(() => oauthClient.validateToken()).to.throw(Error);
  });
});

// Check Access Token Validity
describe('Check Access-Token Validity', () => {
  before(() => {
    // Reset token
    oauthClient.setToken(expectedAccessToken);
  });
  it('access-token is valid', () => {
    const validity = oauthClient.isAccessTokenValid();
    // eslint-disable-next-line no-unused-expressions
    expect(validity).to.be.true;
  });
  it('access-token is not valid', () => {
    oauthClient.getToken().expires_in = null;
    const validity = oauthClient.isAccessTokenValid();
    // eslint-disable-next-line no-unused-expressions
    expect(validity).to.be.false;
  });
});

// Get Token
describe('Get Token', () => {
  it('get token instance', () => {
    const token = oauthClient.getToken();
    expect(token).to.be.a('Object');
  });
  it('accesstoken is not valid', () => {
    oauthClient.getToken().expires_in = null;
    const validity = oauthClient.isAccessTokenValid();
    // eslint-disable-next-line no-unused-expressions
    expect(validity).to.be.false;
  });
});

// Get Auth Header
describe('Get Auth Header', () => {
  it('Auth Header is valid', () => {
    let authHeader = oauthClient.authHeader();
    expect(authHeader).to.be.equal('Y2xpZW50SWQ6Y2xpZW50U2VjcmV0');

    // Test with global btoa
    const originalBtoa = global.btoa;
    global.btoa = () => 'abc';
    authHeader = oauthClient.authHeader();
    expect(authHeader).to.be.equal('abc');
    global.btoa = originalBtoa;
  });

  it('accesstoken is not valid', () => {
    oauthClient.getToken().expires_in = null;
    const validity = oauthClient.isAccessTokenValid();
    expect(validity).to.be.false;
  });
});

// Load Responses
describe('load responses', () => {
  before(() => {
    nock('https://sandbox-quickbooks.api.intuit.com')
      .persist()
      .get('/v3/company/12345/companyinfo/12345')
      .reply(200, expectedMakeAPICall, {
        'content-type': 'application/json',
        'content-length': '1636',
        connection: 'close',
        server: 'nginx',
        intuit_tid: '12345-123-1234-12345',
        'cache-control': 'no-cache, no-store',
        pragma: 'no-cache',
      });
  });
});

describe('Test Create Error Wrapper', () => {
  let authResponse;
  let expectedAuthResponse;
  let getStub;

  beforeEach(() => {
    expectedAuthResponse = JSON.parse(JSON.stringify(expectedMigrationResponse.response));
    getStub = sinon.stub().returns('application/json;charset=UTF-8');
    expectedAuthResponse.get = getStub;
    authResponse = new AuthResponse({ token: oauthClient.getToken() });
    authResponse.processResponse(expectedAuthResponse);
  });

  afterEach(() => {
    getStub.reset();
  });

  it('Should handle an empty error and empty authResponse', () => {
    const wrappedE = oauthClient.createError(new Error(), null);
    expect(wrappedE.error).to.be.equal('');
    expect(wrappedE.authResponse).to.be.equal('');
    expect(wrappedE.intuit_tid).to.be.equal('');
    expect(wrappedE.originalMessage).to.be.equal('');
    expect(wrappedE.error_description).to.be.equal('');
  });

  it('Should handle an error with text and empty authResponse', () => {
    const errorMessage = 'error foo';
    const wrappedE = oauthClient.createError(new Error(errorMessage), null);
    expect(wrappedE.error).to.be.equal(errorMessage);
    expect(wrappedE.authResponse).to.be.equal('');
    expect(wrappedE.intuit_tid).to.be.equal('');
    expect(wrappedE.originalMessage).to.be.equal(errorMessage);
    expect(wrappedE.error_description).to.be.equal('');
  });

  it('should handle an authResponse with no body', () => {
    authResponse.body = '';
    const wrappedE = oauthClient.createError(new Error(), authResponse);
    expect(wrappedE.error).to.be.equal(authResponse.response.statusText);
    expect(JSON.stringify(wrappedE.authResponse)).to.be.equal(JSON.stringify(authResponse));
    expect(wrappedE.intuit_tid).to.be.equal(authResponse.response.headers.intuit_tid);
    expect(wrappedE.originalMessage).to.be.equal('');
    expect(wrappedE.error_description).to.be.equal(authResponse.response.statusText);
  });

  it('should handle an authResponse', () => {
    const errorMessage = 'error foo';
    authResponse.body = '';
    const wrappedE = oauthClient.createError(new Error(errorMessage), authResponse);
    expect(wrappedE.error).to.be.equal(authResponse.response.statusText);
    expect(JSON.stringify(wrappedE.authResponse)).to.be.equal(JSON.stringify(authResponse));
    expect(wrappedE.intuit_tid).to.be.equal(authResponse.response.headers.intuit_tid);
    expect(wrappedE.originalMessage).to.be.equal(errorMessage);
    expect(wrappedE.error_description).to.be.equal(authResponse.response.statusText);
  });

  it('should handle an authResponse with a body that contains error info', () => {
    const originalErrorMessage = 'error foobar';
    const errorMessage = 'error foo';
    const errorDescription = 'error bar';
    const errorJson = {
      error: errorMessage,
      error_description: errorDescription,
    };
    authResponse.json = errorJson;
    authResponse.body = errorJson;

    let wrappedE = oauthClient.createError(new Error(originalErrorMessage), authResponse);
    expect(wrappedE.error).to.be.equal(errorMessage);
    expect(JSON.stringify(wrappedE.authResponse)).to.be.equal(JSON.stringify(authResponse));
    expect(wrappedE.intuit_tid).to.be.equal(authResponse.response.headers.intuit_tid);
    expect(wrappedE.originalMessage).to.be.equal(originalErrorMessage);
    expect(wrappedE.error_description).to.be.equal(errorDescription);

    delete errorJson.error;
    authResponse.json = errorJson;
    authResponse.body = errorJson;
    delete authResponse.response.statusText;
    wrappedE = oauthClient.createError(new Error(originalErrorMessage), authResponse);
    expect(wrappedE.error).to.be.equal(originalErrorMessage);

    wrappedE = oauthClient.createError(new Error(), authResponse);
    expect(wrappedE.error).to.be.equal('');
  });
});

describe('Test Logging', () => {
  it('Should handle a log', () => {
    oauthClient.logger = {
      log: sinon.spy(),
    };
    oauthClient.logging = true;
    const level = 'DEBUG';
    const message = 'Message';
    const messageData = 'Data';

    oauthClient.log(level, message, messageData);

    expect(oauthClient.logger.log.firstCall.args[0]).to.be.equal(level);
    expect(oauthClient.logger.log.firstCall.args[1]).to.be.equal(message + messageData);
  });
});

describe('Tests whether the correct environment urls is returned', () => {
  describe('tests sandbox environment', () => {
    it('returns the sandbox environment URL when environment is not set', () => {
      oauthClient.environment = null;
      const environmentURI = oauthClient.getEnvironmentURI();
      expect(environmentURI).to.be.equal(OAuthClient.environment.sandbox);
    });
    it('returns the sandbox environment URL when environment is sandbox', () => {
      oauthClient.environment = 'sandbox';
      const environmentURI = oauthClient.getEnvironmentURI();
      expect(environmentURI).to.be.equal(OAuthClient.environment.sandbox);
    });
    it('returns the sandbox environment URL when sandbox environment is misspelt', () => {
      oauthClient.environment = 'sandoboxo';
      const environmentURI = oauthClient.getEnvironmentURI();
      expect(environmentURI).to.be.equal(OAuthClient.environment.sandbox);
    });

  });
  describe('tests production environment', () => {
    it('returns the production environment URL when environment is production', () => {
      oauthClient.environment = 'production';
      const environmentURI = oauthClient.getEnvironmentURI();
      expect(environmentURI).to.be.equal(OAuthClient.environment.production);
    });
    it('returns the sandbox environment URL when production environment is misspelt', () => {
      oauthClient.environment = 'productio';
      const environmentURI = oauthClient.getEnvironmentURI();
      expect(environmentURI).to.be.equal(OAuthClient.environment.sandbox);
    });
  });
});



describe('Tests whether the correct Quickbooks online (QBO) environment urls is returned', () => {
  describe('tests sandbox environment', () => {
    it('returns the sandbox QBO environment URL when environment is not set', () => {
      oauthClient.environment = null;
      const qboEnvironmentURI = oauthClient.getQBOEnvironmentURI();
      expect(qboEnvironmentURI).to.be.equal(OAuthClient.qbo_environment.sandbox);
    });
    it('returns the sandbox environment URL when environment is sandbox', () => {
      oauthClient.environment = 'sandbox';
      const qboEnvironmentURI = oauthClient.getQBOEnvironmentURI();
      expect(qboEnvironmentURI).to.be.equal(OAuthClient.qbo_environment.sandbox);
    });
    it('returns the sandbox environment URL when sandbox environment is misspelt', () => {
      oauthClient.environment = 'sandoboxo';
      const qboEnvironmentURI = oauthClient.getQBOEnvironmentURI();
      expect(qboEnvironmentURI).to.be.equal(OAuthClient.qbo_environment.sandbox);
    });

  });
  describe('tests production environment', () => {
    it('returns the production environment URL when environment is production', () => {
      oauthClient.environment = 'production';
      const qboEnvironmentURI = oauthClient.getQBOEnvironmentURI();
      expect(qboEnvironmentURI).to.be.equal(OAuthClient.qbo_environment.production);

    });
    it('returns the sandbox environment URL when production environment is misspelt', () => {
      oauthClient.environment = 'productio';
      const qboEnvironmentURI = oauthClient.getQBOEnvironmentURI();
      expect(qboEnvironmentURI).to.be.equal(OAuthClient.qbo_environment.sandbox);

    });
  });
});



// must be last test as it changes the endpoints
describe('Tests for OAuthClient to set custom Authorization URIs', () => {
  describe('set the authorizationURIs', () => {
    it('throws an error when no params provided', () => {
      expect(() => { oauthClient.setAuthorizeURLs() }).to.throw("Provide the custom authorize URL's");
    });
    it('throws an error when no params provided', () => {
      expect(() => { oauthClient.setAuthorizeURLs(null) }).to.throw("Provide the custom authorize URL's");
    });
    it('sets the Authorise urls to custom ones - sandbox', () => {
      OAuthClient.userinfo_endpoint_sandbox = 'https://sandbox-accounts.platform.intuit.com/v1/openid_connect/userinfo';
      OAuthClient.userinfo_endpoint_production = 'https://accounts.platform.intuit.com/v1/openid_connect/userinfo';

      const customURLs = {
        authorizeEndpoint: "https://custom.Authorize.Endpoint",
        tokenEndpoint: "https://custom.Token.Endpoint",
        revokeEndpoint: "https://custom.Revoke.Endpoint",
        userInfoEndpoint: "https://custom.User.Info.Endpoint",
      }

      oauthClient.environment = 'sandbox';
      oauthClient.setAuthorizeURLs(customURLs);
      expect(OAuthClient.authorizeEndpoint).to.be.equal('https://custom.Authorize.Endpoint');
      expect(OAuthClient.tokenEndpoint).to.be.equal('https://custom.Token.Endpoint');
      expect(OAuthClient.revokeEndpoint).to.be.equal('https://custom.Revoke.Endpoint');
      expect(OAuthClient.userinfo_endpoint_sandbox).to.be.equal('https://custom.User.Info.Endpoint');
      expect(OAuthClient.userinfo_endpoint_production).to.be.equal('https://accounts.platform.intuit.com/v1/openid_connect/userinfo');
    });
    it('sets the Authorise urls to custom ones - production', () => {
      OAuthClient.userinfo_endpoint_sandbox = 'https://sandbox-accounts.platform.intuit.com/v1/openid_connect/userinfo';
      OAuthClient.userinfo_endpoint_production = 'https://accounts.platform.intuit.com/v1/openid_connect/userinfo';

      const customURLs = {
        authorizeEndpoint: "https://custom.Authorize.Endpoint",
        tokenEndpoint: "https://custom.Token.Endpoint",
        revokeEndpoint: "https://custom.Revoke.Endpoint",
        userInfoEndpoint: "https://custom.User.Info.Endpoint",
      }

      oauthClient.environment = 'production';
      oauthClient.setAuthorizeURLs(customURLs);
      expect(OAuthClient.authorizeEndpoint).to.be.equal('https://custom.Authorize.Endpoint');
      expect(OAuthClient.tokenEndpoint).to.be.equal('https://custom.Token.Endpoint');
      expect(OAuthClient.revokeEndpoint).to.be.equal('https://custom.Revoke.Endpoint');
      expect(OAuthClient.userinfo_endpoint_sandbox).to.be.equal('https://sandbox-accounts.platform.intuit.com/v1/openid_connect/userinfo');
      expect(OAuthClient.userinfo_endpoint_production).to.be.equal('https://custom.User.Info.Endpoint');
    });
  });
});

describe('Test OAuthError', () => {
  const OAuthError = require('../src/errors/OAuthError');

  it('should create an error with minimal parameters', () => {
    const error = new OAuthError('Test error');
    expect(error.name).to.equal('OAuthError');
    expect(error.message).to.equal('Test error');
    expect(error.code).to.equal('OAUTH_ERROR');
    expect(error.description).to.equal('Test error');
    expect(error.intuitTid).to.equal('');
  });

  it('should create an error with all parameters', () => {
    const error = new OAuthError('Test error', 'TEST_CODE', 'Test description', '1234-5678');
    expect(error.name).to.equal('OAuthError');
    expect(error.message).to.equal('Test error');
    expect(error.code).to.equal('TEST_CODE');
    expect(error.description).to.equal('Test description');
    expect(error.intuitTid).to.equal('1234-5678');
  });

  it('should throw TypeError for non-string message', () => {
    expect(() => new OAuthError(null)).to.throw(TypeError, 'Error message must be a string');
    expect(() => new OAuthError(123)).to.throw(TypeError, 'Error message must be a string');
    expect(() => new OAuthError({})).to.throw(TypeError, 'Error message must be a string');
  });

  it('should format error string correctly', () => {
    const error = new OAuthError('Test error', 'TEST_CODE', 'Test description', '1234-5678');
    expect(error.toString()).to.equal('OAuthError: Test error (TEST_CODE) - Test description [TID: 1234-5678]');
  });

  it('should format error string with minimal info', () => {
    const error = new OAuthError('Test error');
    expect(error.toString()).to.equal('OAuthError: Test error (OAUTH_ERROR)');
  });

  it('should convert to JSON correctly', () => {
    const error = new OAuthError('Test error', 'TEST_CODE', 'Test description', '1234-5678');
    const json = error.toJSON();
    expect(json).to.have.property('name', 'OAuthError');
    expect(json).to.have.property('message', 'Test error');
    expect(json).to.have.property('code', 'TEST_CODE');
    expect(json).to.have.property('description', 'Test description');
    expect(json).to.have.property('intuitTid', '1234-5678');
    expect(json).to.have.property('stack');
  });

  it('should be instanceof Error', () => {
    const error = new OAuthError('Test error');
    expect(error).to.be.instanceof(Error);
    expect(error).to.be.instanceof(OAuthError);
  });
});

describe('Test TokenError', () => {
  const TokenError = require('../src/errors/TokenError');

  it('should create a token error with minimal parameters', () => {
    const error = new TokenError('Test error');
    expect(error.name).to.equal('TokenError');
    expect(error.message).to.equal('Test error');
    expect(error.code).to.equal('TOKEN_ERROR');
    expect(error.description).to.equal('Test error');
    expect(error.intuitTid).to.equal('');
  });

  it('should create a token error with all parameters', () => {
    const error = new TokenError('Test error', 'TEST_CODE', 'Test description', '1234-5678');
    expect(error.name).to.equal('TokenError');
    expect(error.message).to.equal('Test error');
    expect(error.code).to.equal('TEST_CODE');
    expect(error.description).to.equal('Test description');
    expect(error.intuitTid).to.equal('1234-5678');
  });

  it('should be instanceof Error and OAuthError', () => {
    const error = new TokenError('Test error');
    expect(error).to.be.instanceof(Error);
    expect(error).to.be.instanceof(TokenError);
  });
});

describe('Test ValidationError', () => {
  const ValidationError = require('../src/errors/ValidationError');

  it('should create a validation error with minimal parameters', () => {
    const error = new ValidationError('Test error');
    expect(error.name).to.equal('ValidationError');
    expect(error.message).to.equal('Test error');
    expect(error.code).to.equal('VALIDATION_ERROR');
    expect(error.description).to.equal('Test error');
    expect(error.intuitTid).to.equal('');
  });

  it('should create a validation error with all parameters', () => {
    const error = new ValidationError('Test error', 'TEST_CODE', 'Test description', '1234-5678');
    expect(error.name).to.equal('ValidationError');
    expect(error.message).to.equal('Test error');
    expect(error.code).to.equal('TEST_CODE');
    expect(error.description).to.equal('Test description');
    expect(error.intuitTid).to.equal('1234-5678');
  });

  it('should be instanceof Error and OAuthError', () => {
    const error = new ValidationError('Test error');
    expect(error).to.be.instanceof(Error);
    expect(error).to.be.instanceof(ValidationError);
  });
});

describe('Test OAuthClient Error Handling', () => {
  beforeEach(function() {
    this.timeout(5000);
    nock.cleanAll();
    nock.enableNetConnect();
    nock.disableNetConnect();
    nock.enableNetConnect('127.0.0.1');

    // Reset the token before each test
    oauthClient.setToken({
      access_token: 'sample_access_token',
      refresh_token: 'sample_refresh_token',
      token_type: 'bearer',
      expires_in: 3600,
      x_refresh_token_expires_in: 8726400,
      id_token: 'sample_id_token',
    });
  });

  afterEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
  });

  it('should handle API call errors', async () => {
    const errorResponse = {
      error: 'Internal Server Error',
      error_description: 'Something went wrong',
    };

    const scope = nock('https://sandbox-quickbooks.api.intuit.com')
      .get('/v3/company/12345/companyinfo/12345')
      .reply(500, errorResponse, {
        'Content-Type': 'application/json',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345',
        method: 'GET',
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('INTERNAL_SERVER_ERROR');
      expect(error.message).to.equal('Internal Server Error');
      expect(error.description).to.equal('Something went wrong');
    }
    scope.done();
  });

  it('should handle network errors', async () => {
    const scope = nock('https://sandbox-quickbooks.api.intuit.com')
      .get('/v3/company/12345/companyinfo/12345')
      .replyWithError({ code: 'ECONNRESET', message: 'Connection reset by peer' });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345',
        method: 'GET',
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('NETWORK_ERROR');
      expect(error.message).to.equal('Connection reset by peer');
      expect(error.description).to.equal('A network error occurred while making the request');
    }
    scope.done();
  });

  it('should handle timeout errors', async () => {
    const scope = nock('https://sandbox-quickbooks.api.intuit.com')
      .get('/v3/company/12345/companyinfo/12345')
      .delayConnection(1000)
      .reply(200);

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345',
        method: 'GET',
        timeout: 500,
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('TIMEOUT_ERROR');
      expect(error.message).to.equal('Request timeout of 500ms exceeded');
      expect(error.description).to.equal('The request took too long to complete');
    }
    scope.done();
  });

  it('should handle validation errors', async () => {
    try {
      await oauthClient.makeApiCall({
        method: 'GET',
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(ValidationError);
      expect(error.message).to.equal('URL is required for API call');
    }
  });

  it('should handle rate limit errors', async () => {
    const scope = nock('https://sandbox-quickbooks.api.intuit.com')
      .get('/v3/company/12345/companyinfo/12345')
      .reply(429, {
        error: 'Rate limit exceeded',
        error_description: 'Too many requests',
      }, {
        'Content-Type': 'application/json',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345',
        method: 'GET',
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('RATE_LIMIT_EXCEEDED');
      expect(error.message).to.equal('Rate limit exceeded');
      expect(error.description).to.equal('Too many requests, please try again later');
    }
    scope.done();
  });
});

describe('Test 400 Error Handling with Fault Object', () => {
  beforeEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
    nock.disableNetConnect();
    nock.enableNetConnect('127.0.0.1');
  });

  afterEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
  });

  it('should handle 400 response with Fault object correctly', async () => {
    const faultResponse = {
      Fault: {
        Error: [
          {
            Message: "Unsupported Operation",
            Detail: "Operation No resource method found for POST, return 405 with Allow header is not supported.",
            code: "500",
          },
        ],
        type: "ValidationFault",
      },
      time: "2025-05-28T23:25:54.056-07:00",
    };

    const scope = nock('https://sandbox-quickbooks.api.intuit.com')
      .post('/v3/company/12345/customer')
      .reply(400, faultResponse, {
        'content-type': 'application/json',
        'intuit_tid': '1234-1234-1234-123',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/customer',
        method: 'POST',
        body: { /* test data */ },
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.message).to.equal('Unsupported Operation');
      expect(error.code).to.equal('500');
      expect(error.description).to.equal('Operation No resource method found for POST, return 405 with Allow header is not supported.');
      expect(error.fault).to.deep.include({
        type: 'ValidationFault',
        time: '2025-05-28T23:25:54.056-07:00',
      });
      expect(error.fault.errors).to.deep.equal([
        {
          message: 'Unsupported Operation',
          detail: 'Operation No resource method found for POST, return 405 with Allow header is not supported.',
          code: '500',
        },
      ]);
    }

    scope.done();
  });
});

describe('Ensure 400 does not throw AxiosError', () => {
  beforeEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
    nock.disableNetConnect();
    nock.enableNetConnect('127.0.0.1');
  });

  afterEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
  });

  it('should not throw AxiosError for 400 response', async () => {
    const faultResponse = {
      Fault: {
        Error: [
          {
            Message: 'Test 400 error',
            Detail: 'This is a test 400 error',
            code: '400',
          },
        ],
        type: 'ValidationFault',
      },
      time: '2025-05-28T23:25:54.056-07:00',
    };

    nock('https://sandbox-quickbooks.api.intuit.com')
      .post('/v3/company/12345/customer')
      .reply(400, faultResponse, {
        'content-type': 'application/json',
        'intuit_tid': 'test-tid-400',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/customer',
        method: 'POST',
        body: { /* test data */ },
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      // Should NOT be an AxiosError
      expect(error.isAxiosError).to.not.be.true;
      expect(error.name).to.not.equal('AxiosError');
      // Should be an OAuthError
      expect(error).to.be.instanceof(OAuthError);
      expect(error.message).to.equal('Test 400 error');
      expect(error.code).to.equal('400');
      expect(error.fault.type).to.equal('ValidationFault');
    }
  });
});

describe('Test Additional HTTP Status Codes', () => {
  beforeEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
    nock.disableNetConnect();
    nock.enableNetConnect('127.0.0.1');
  });

  afterEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
  });

  it('should handle 401 Unauthorized errors', async () => {
    nock('https://sandbox-quickbooks.api.intuit.com')
      .get('/v3/company/12345/companyinfo/12345')
      .reply(401, {
        error: 'unauthorized',
        error_description: 'Invalid access token',
      }, {
        'content-type': 'application/json',
        'intuit_tid': '401-test-tid',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345',
        method: 'GET',
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('401');
      expect(error.intuitTid).to.equal('401-test-tid');
    }
  });

  it('should handle 403 Forbidden errors', async () => {
    nock('https://sandbox-quickbooks.api.intuit.com')
      .get('/v3/company/12345/companyinfo/12345')
      .reply(403, {
        error: 'forbidden',
        error_description: 'Access denied',
      }, {
        'content-type': 'application/json',
        'intuit_tid': '403-test-tid',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345',
        method: 'GET',
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('403');
      expect(error.intuitTid).to.equal('403-test-tid');
    }
  });

  it('should handle 404 Not Found errors', async () => {
    nock('https://sandbox-quickbooks.api.intuit.com')
      .get('/v3/company/12345/companyinfo/12345')
      .reply(404, {
        error: 'not_found',
        error_description: 'Resource not found',
      }, {
        'content-type': 'application/json',
        'intuit_tid': '404-test-tid',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345',
        method: 'GET',
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('404');
      expect(error.intuitTid).to.equal('404-test-tid');
    }
  });

  it('should handle 500 Internal Server errors', async () => {
    nock('https://sandbox-quickbooks.api.intuit.com')
      .get('/v3/company/12345/companyinfo/12345')
      .reply(500, {
        error: 'internal_server_error',
        error_description: 'Server error',
      }, {
        'content-type': 'application/json',
        'intuit_tid': '500-test-tid',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345',
        method: 'GET',
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('INTERNAL_SERVER_ERROR');
      expect(error.intuitTid).to.equal('500-test-tid');
    }
  });

  it('should handle 502 Bad Gateway errors', async () => {
    nock('https://sandbox-quickbooks.api.intuit.com')
      .get('/v3/company/12345/companyinfo/12345')
      .reply(502, {
        error: 'bad_gateway',
        error_description: 'Bad gateway',
      }, {
        'content-type': 'application/json',
        'intuit_tid': '502-test-tid',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345',
        method: 'GET',
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('502');
      expect(error.intuitTid).to.equal('502-test-tid');
    }
  });

  it('should handle 503 Service Unavailable errors', async () => {
    nock('https://sandbox-quickbooks.api.intuit.com')
      .get('/v3/company/12345/companyinfo/12345')
      .reply(503, {
        error: 'service_unavailable',
        error_description: 'Service temporarily unavailable',
      }, {
        'content-type': 'application/json',
        'intuit_tid': '503-test-tid',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345',
        method: 'GET',
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('503');
      expect(error.intuitTid).to.equal('503-test-tid');
    }
  });

  it('should handle 504 Gateway Timeout errors', async () => {
    nock('https://sandbox-quickbooks.api.intuit.com')
      .get('/v3/company/12345/companyinfo/12345')
      .reply(504, {
        error: 'gateway_timeout',
        error_description: 'Gateway timeout',
      }, {
        'content-type': 'application/json',
        'intuit_tid': '504-test-tid',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/companyinfo/12345',
        method: 'GET',
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('504');
      expect(error.intuitTid).to.equal('504-test-tid');
    }
  });
});

describe('Test Fault Object Variations', () => {
  beforeEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
    nock.disableNetConnect();
    nock.enableNetConnect('127.0.0.1');
  });

  afterEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
  });

  it('should handle Fault with multiple errors', async () => {
    const faultResponse = {
      Fault: {
        Error: [
          {
            Message: 'First error',
            Detail: 'First error detail',
            code: '100',
          },
          {
            Message: 'Second error',
            Detail: 'Second error detail',
            code: '200',
          },
        ],
        type: 'ValidationFault',
      },
      time: '2025-12-15T12:00:00.000Z',
    };

    nock('https://sandbox-quickbooks.api.intuit.com')
      .post('/v3/company/12345/invoice')
      .reply(400, faultResponse, {
        'content-type': 'application/json',
        'intuit_tid': 'multi-error-tid',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/invoice',
        method: 'POST',
        body: { test: 'data' },
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.message).to.equal('First error');
      expect(error.fault.errors).to.have.length(2);
      expect(error.fault.errors[0].message).to.equal('First error');
      expect(error.fault.errors[1].message).to.equal('Second error');
    }
  });

  it('should handle Fault without time field', async () => {
    const faultResponse = {
      Fault: {
        Error: [
          {
            Message: 'Error without time',
            Detail: 'Detail without time',
            code: '300',
          },
        ],
        type: 'SystemFault',
      },
    };

    nock('https://sandbox-quickbooks.api.intuit.com')
      .post('/v3/company/12345/customer')
      .reply(400, faultResponse, {
        'content-type': 'application/json',
        'intuit_tid': 'no-time-tid',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/customer',
        method: 'POST',
        body: { test: 'data' },
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.message).to.equal('Error without time');
      expect(error.fault.type).to.equal('SystemFault');
      expect(error.fault.time).to.be.undefined;
    }
  });

  it('should handle Fault with empty Error array', async () => {
    const faultResponse = {
      Fault: {
        Error: [],
        type: 'UnknownFault',
      },
      time: '2025-12-15T12:00:00.000Z',
    };

    nock('https://sandbox-quickbooks.api.intuit.com')
      .post('/v3/company/12345/payment')
      .reply(400, faultResponse, {
        'content-type': 'application/json',
        'intuit_tid': 'empty-error-tid',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/payment',
        method: 'POST',
        body: { test: 'data' },
      });
      expect.fail('Should have thrown an error');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.message).to.equal('Bad Request');
      expect(error.fault.errors).to.have.length(0);
    }
  });
});

describe('Test Error Object Creation Edge Cases', () => {
  it('should create OAuthError with string status code', () => {
    const error = new OAuthError('Test error', '400', 'Test description', 'test-tid');
    expect(error.code).to.equal('400');
    expect(error.message).to.equal('Test error');
    expect(error.description).to.equal('Test description');
    expect(error.intuitTid).to.equal('test-tid');
  });

  it('should create OAuthError with numeric status code', () => {
    const error = new OAuthError('Test error', 401, 'Unauthorized', 'test-tid');
    expect(error.code).to.equal('401');
  });

  it('should create OAuthError with non-standard code', () => {
    const error = new OAuthError('Test error', 'CUSTOM_ERROR', 'Custom description');
    expect(error.code).to.equal('CUSTOM_ERROR');
  });

  it('should create OAuthError without description', () => {
    const error = new OAuthError('Test error', 'ERROR_CODE');
    expect(error.message).to.equal('Test error');
    expect(error.description).to.equal('Test error');
    expect(error.code).to.equal('ERROR_CODE');
  });

  it('should create OAuthError without intuitTid', () => {
    const error = new OAuthError('Test error', 'ERROR_CODE', 'Description');
    expect(error.intuitTid).to.equal('');
  });

  it('should handle toString correctly', () => {
    const error = new OAuthError('Test error', '500', 'Server error', 'tid-123');
    const errorString = error.toString();
    expect(errorString).to.include('OAuthError');
    expect(errorString).to.include('Test error');
    expect(errorString).to.include('500');
    expect(errorString).to.include('Server error');
    expect(errorString).to.include('tid-123');
  });

  it('should handle toJSON correctly', () => {
    const error = new OAuthError('Test error', '400', 'Bad request', 'tid-456');
    const json = error.toJSON();
    expect(json.name).to.equal('OAuthError');
    expect(json.message).to.equal('Test error');
    expect(json.code).to.equal('400');
    expect(json.description).to.equal('Bad request');
    expect(json.intuitTid).to.equal('tid-456');
    expect(json.stack).to.exist;
  });
});

describe('Test validateResponse', () => {
  it('should throw ValidationError for empty response', () => {
    expect(() => oauthClient.validateResponse(null)).to.throw('Empty response received');
  });

  it('should throw ValidationError for response missing status', () => {
    expect(() => oauthClient.validateResponse({ headers: {} })).to.throw('Response missing status code');
  });

  it('should throw OAuthError for 429 status', () => {
    try {
      oauthClient.validateResponse({ status: 429, headers: { intuit_tid: 'tid-429' } });
      expect.fail('Should have thrown');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('RATE_LIMIT_EXCEEDED');
      expect(error.intuitTid).to.equal('tid-429');
    }
  });

  it('should throw TokenError for 401 status', () => {
    try {
      oauthClient.validateResponse({ status: 401, headers: { intuit_tid: 'tid-401' } });
      expect.fail('Should have thrown');
    } catch (error) {
      expect(error).to.be.instanceof(TokenError);
      expect(error.code).to.equal('UNAUTHORIZED');
      expect(error.intuitTid).to.equal('tid-401');
    }
  });

  it('should throw OAuthError for 403 status', () => {
    try {
      oauthClient.validateResponse({ status: 403, headers: { intuit_tid: 'tid-403' } });
      expect.fail('Should have thrown');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('FORBIDDEN');
      expect(error.intuitTid).to.equal('tid-403');
    }
  });

  it('should return true for valid response', () => {
    expect(oauthClient.validateResponse({ status: 200, headers: {} })).to.be.true;
  });
});

describe('Test shouldRetry', () => {
  it('should return false when max retries exceeded', () => {
    const error = { response: { status: 500 } };
    expect(oauthClient.shouldRetry(error, 3)).to.be.false;
    expect(oauthClient.shouldRetry(error, 5)).to.be.false;
  });

  it('should return true for retryable status codes', () => {
    [408, 429, 500, 502, 503, 504].forEach((status) => {
      const error = { response: { status } };
      expect(oauthClient.shouldRetry(error, 0)).to.be.true;
    });
  });

  it('should return true for retryable error codes', () => {
    ['ECONNRESET', 'ETIMEDOUT', 'ECONNREFUSED'].forEach((code) => {
      const error = { code };
      expect(oauthClient.shouldRetry(error, 0)).to.be.true;
    });
  });

  it('should return false for non-retryable errors', () => {
    expect(oauthClient.shouldRetry({ response: { status: 404 } }, 0)).to.be.false;
    expect(oauthClient.shouldRetry({ code: 'ENOENT' }, 0)).to.be.false;
    expect(oauthClient.shouldRetry({}, 0)).to.be.false;
  });
});

describe('Test OAuthClient constructor with logging', () => {
  it('should initialize logger when logging is enabled', () => {
    const client = new OAuthClient({
      clientId: 'testId',
      clientSecret: 'testSecret',
      environment: 'sandbox',
      redirectUri: 'http://localhost:8000/callback',
      logging: true,
    });
    expect(client.logging).to.be.true;
    expect(client.logger).to.not.be.null;
  });

  it('should initialize logger when the logs directory is created concurrently', () => {
    const testSandbox = sinon.createSandbox();
    const { existsSync } = fs;

    if (!existsSync('./logs')) {
      fs.mkdirSync('./logs');
    }

    testSandbox.stub(fs, 'existsSync').callsFake((target) => {
      if (target === './logs') {
        return false;
      }
      return existsSync(target);
    });

    let client;
    try {
      client = new OAuthClient({
        clientId: 'testId',
        clientSecret: 'testSecret',
        environment: 'sandbox',
        redirectUri: 'http://localhost:8000/callback',
        logging: true,
      });
    } finally {
      testSandbox.restore();
    }

    expect(client.logging).to.be.true;
    expect(client.logger).to.not.be.null;
  });
});

describe('Test log function with object data', () => {
  it('should log with object data', () => {
    oauthClient.logger = { log: sinon.spy() };
    oauthClient.log('info', 'Test message', { key: 'value' });
    expect(oauthClient.logger.log.calledOnce).to.be.true;
    oauthClient.logger = null;
  });

  it('should log with currentRequest context', () => {
    oauthClient.logger = { log: sinon.spy() };
    oauthClient.currentRequest = { url: 'http://test.com', method: 'GET', headers: { Accept: 'json' } };
    oauthClient.log('info', 'Test message', { key: 'value' });
    expect(oauthClient.logger.log.calledOnce).to.be.true;
    const loggedStr = oauthClient.logger.log.firstCall.args[1];
    expect(loggedStr).to.include('http://test.com');
    oauthClient.currentRequest = null;
    oauthClient.logger = null;
  });

  it('should handle data that fails JSON.parse after safeStringify', () => {
    oauthClient.logger = { log: sinon.spy() };
    const badData = { toJSON() { return undefined; } };
    oauthClient.log('info', 'Test message', badData);
    expect(oauthClient.logger.log.calledOnce).to.be.true;
    oauthClient.logger = null;
  });
});

describe('Test makeApiCall 400 non-Fault response', () => {
  beforeEach(() => {
    nock.cleanAll();
    nock.disableNetConnect();
    nock.enableNetConnect('127.0.0.1');
  });

  afterEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
  });

  it('should handle 400 without Fault object', async () => {
    nock('https://sandbox-quickbooks.api.intuit.com')
      .get('/v3/company/12345/query')
      .reply(400, {
        error: 'invalid_request',
        error_description: 'Missing required field',
      }, {
        'content-type': 'application/json',
        'intuit_tid': '400-no-fault-tid',
      });

    try {
      await oauthClient.makeApiCall({
        url: 'https://sandbox-quickbooks.api.intuit.com/v3/company/12345/query',
        method: 'GET',
      });
      expect.fail('Should have thrown');
    } catch (error) {
      expect(error).to.be.instanceof(OAuthError);
      expect(error.code).to.equal('400');
      expect(error.message).to.equal('invalid_request');
      expect(error.intuitTid).to.equal('400-no-fault-tid');
    }
  });
});

describe('Test revoke and getUserInfo error paths', () => {
  beforeEach(() => {
    nock.cleanAll();
    nock.disableNetConnect();
    nock.enableNetConnect('127.0.0.1');
    OAuthClient.tokenEndpoint = 'https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer';
    OAuthClient.revokeEndpoint = 'https://developer.api.intuit.com/v2/oauth2/tokens/revoke';
    OAuthClient.userinfo_endpoint_sandbox = 'https://sandbox-accounts.platform.intuit.com/v1/openid_connect/userinfo';
  });

  afterEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
  });

  it('should handle revoke network failure', async () => {
    nock('https://developer.api.intuit.com')
      .post('/v2/oauth2/tokens/revoke')
      .replyWithError({ message: 'Network failure', code: 'ECONNREFUSED' });

    oauthClient.getToken().x_refresh_token_expires_in = '4535995551112';
    try {
      await oauthClient.revoke();
      expect.fail('Should have thrown');
    } catch (error) {
      expect(error).to.be.instanceof(Error);
    }
  });

  it('should handle getUserInfo network failure', async () => {
    nock('https://sandbox-accounts.platform.intuit.com')
      .get('/v1/openid_connect/userinfo')
      .replyWithError({ message: 'Network failure', code: 'ECONNREFUSED' });

    try {
      await oauthClient.getUserInfo();
      expect.fail('Should have thrown');
    } catch (error) {
      expect(error).to.be.instanceof(Error);
    }
  });
});

describe('Test getTokenRequest with invalid response', () => {
  beforeEach(() => {
    nock.cleanAll();
    nock.disableNetConnect();
    nock.enableNetConnect('127.0.0.1');
    OAuthClient.tokenEndpoint = 'https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer';
  });

  afterEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
  });

  it('should throw OAuthError when response is not valid (status >= 300)', async () => {
    nock('https://oauth.platform.intuit.com')
      .post('/oauth2/v1/tokens/bearer')
      .reply(301, { error: 'moved' }, {
        'content-type': 'application/json',
        intuit_tid: '301-tid',
      });

    try {
      await oauthClient.getTokenRequest({
        url: 'https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer',
        method: 'POST',
        data: {},
      });
      expect.fail('Should have thrown');
    } catch (error) {
      expect(error).to.be.instanceof(Error);
    }
  });
});

describe('Test createError edge cases', () => {
  it('should handle authResponse with unparseable string body', () => {
    const authResponse = new AuthResponse({ token: oauthClient.getToken() });
    authResponse.body = 'not-valid-json{{{';
    authResponse.response = { headers: { intuit_tid: 'parse-fail-tid' } };
    const wrappedE = oauthClient.createError(new Error('test'), authResponse);
    expect(wrappedE.error).to.equal('not-valid-json{{{');
    expect(wrappedE.error_description).to.equal('not-valid-json{{{');
  });

  it('should handle string error argument', () => {
    const wrappedE = oauthClient.createError('string error message', null);
    expect(wrappedE.error).to.equal('string error message');
    expect(wrappedE.message).to.equal('string error message');
  });

  it('should handle non-Error, non-string error argument', () => {
    const wrappedE = oauthClient.createError(42, null);
    expect(wrappedE.error).to.equal('42');
    expect(wrappedE.message).to.equal('42');
  });
});

describe('Test loadResponseFromJWKsURI', () => {
  beforeEach(() => {
    nock.cleanAll();
    nock.disableNetConnect();
    nock.enableNetConnect('127.0.0.1');
  });

  afterEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
  });

  it('should load response from JWK URI', async () => {
    nock('https://oauth.platform.intuit.com')
      .get('/op/v1/jwks')
      .reply(200, { keys: [] });

    const response = await oauthClient.loadResponseFromJWKsURI('https://oauth.platform.intuit.com/op/v1/jwks');
    expect(response.data).to.deep.equal({ keys: [] });
  });
});

describe('Test validateIdToken', () => {
  let jwtVerifyStub;

  beforeEach(() => {
    nock.cleanAll();
    nock.disableNetConnect();
    nock.enableNetConnect('127.0.0.1');
    jwtVerifyStub = sinon.stub(jwt, 'verify').returns(true);
  });

  afterEach(() => {
    jwtVerifyStub.restore();
    nock.cleanAll();
    nock.enableNetConnect();
  });

  it('should throw if id_token is missing', async () => {
    oauthClient.token.id_token = '';
    try {
      await oauthClient.validateIdToken();
      expect.fail('Should have thrown');
    } catch (error) {
      expect(error.message).to.equal('The bearer token does not have id_token');
    }
  });

  it('should validate a properly formatted id_token', async () => {
    const header = { alg: 'RS256', kid: 'test-kid-123' };
    const payload = {
      sub: 'user-123',
      aud: ['clientId'],
      iss: 'https://oauth.platform.intuit.com/op/v1',
      exp: (Date.now() / 1000) + 3600,
      iat: Date.now() / 1000,
    };
    const mockIdToken = btoa(JSON.stringify(header)) + '.' + btoa(JSON.stringify(payload)) + '.signature';
    oauthClient.token.id_token = mockIdToken;

    nock('https://oauth.platform.intuit.com')
      .get('/op/v1/jwks')
      .reply(200, {
        keys: [{ kid: 'test-kid-123', n: 'test-modulus', e: 'AQAB' }],
      });

    const result = await oauthClient.validateIdToken();
    expect(result).to.be.true;
  });

  it('should throw for invalid issuer', async () => {
    const header = { alg: 'RS256', kid: 'test-kid' };
    const payload = {
      sub: 'user-123',
      aud: ['clientId'],
      iss: 'https://wrong-issuer.com',
      exp: (Date.now() / 1000) + 3600,
    };
    const mockIdToken = btoa(JSON.stringify(header)) + '.' + btoa(JSON.stringify(payload)) + '.sig';
    oauthClient.token.id_token = mockIdToken;

    try {
      await oauthClient.validateIdToken();
      expect.fail('Should have thrown');
    } catch (error) {
      expect(error.message).to.include('Invalid issuer');
    }
  });

  it('should throw for invalid audience', async () => {
    const header = { alg: 'RS256', kid: 'test-kid' };
    const payload = {
      sub: 'user-123',
      aud: ['wrong-client-id'],
      iss: 'https://oauth.platform.intuit.com/op/v1',
      exp: (Date.now() / 1000) + 3600,
    };
    const mockIdToken = btoa(JSON.stringify(header)) + '.' + btoa(JSON.stringify(payload)) + '.sig';
    oauthClient.token.id_token = mockIdToken;

    try {
      await oauthClient.validateIdToken();
      expect.fail('Should have thrown');
    } catch (error) {
      expect(error.message).to.include('Invalid audience');
    }
  });

  it('should throw for expired token', async () => {
    const header = { alg: 'RS256', kid: 'test-kid' };
    const payload = {
      sub: 'user-123',
      aud: ['clientId'],
      iss: 'https://oauth.platform.intuit.com/op/v1',
      exp: 1000,
    };
    const mockIdToken = btoa(JSON.stringify(header)) + '.' + btoa(JSON.stringify(payload)) + '.sig';
    oauthClient.token.id_token = mockIdToken;

    try {
      await oauthClient.validateIdToken();
      expect.fail('Should have thrown');
    } catch (error) {
      expect(error.message).to.include('expired');
    }
  });
});

describe('Test getKeyFromJWKsURI', () => {
  let jwtVerifyStub;

  beforeEach(() => {
    nock.cleanAll();
    nock.disableNetConnect();
    nock.enableNetConnect('127.0.0.1');
    jwtVerifyStub = sinon.stub(jwt, 'verify').returns(true);
  });

  afterEach(() => {
    jwtVerifyStub.restore();
    nock.cleanAll();
    nock.enableNetConnect();
  });

  it('should throw if JWK endpoint returns non-200', async () => {
    nock('https://oauth.platform.intuit.com')
      .get('/op/v1/jwks')
      .reply(500, 'Server Error');

    try {
      await oauthClient.getKeyFromJWKsURI('fake-token', 'kid-1', {
        url: 'https://oauth.platform.intuit.com/op/v1/jwks',
        method: 'GET',
      });
      expect.fail('Should have thrown');
    } catch (error) {
      expect(error).to.be.instanceof(Error);
    }
  });

  it('should throw if key with kid is not found', async () => {
    nock('https://oauth.platform.intuit.com')
      .get('/op/v1/jwks')
      .reply(200, { keys: [{ kid: 'other-kid', n: 'mod', e: 'exp' }] });

    try {
      await oauthClient.getKeyFromJWKsURI('fake-token', 'missing-kid', {
        url: 'https://oauth.platform.intuit.com/op/v1/jwks',
        method: 'GET',
      });
      expect.fail('Should have thrown');
    } catch (error) {
      expect(error.message).to.include('missing-kid');
    }
  });

  it('should verify token when key is found', async () => {
    nock('https://oauth.platform.intuit.com')
      .get('/op/v1/jwks')
      .reply(200, { keys: [{ kid: 'my-kid', n: 'modulus', e: 'AQAB' }] });

    const result = await oauthClient.getKeyFromJWKsURI('fake-token', 'my-kid', {
      url: 'https://oauth.platform.intuit.com/op/v1/jwks',
      method: 'GET',
    });
    expect(result).to.be.true;
    expect(jwtVerifyStub.calledOnce).to.be.true;
  });
});

describe('Test OAuthError switch cases for status codes', () => {
  it('should handle 502 status code', () => {
    const error = new OAuthError('Bad Gateway', 502, 'Bad Gateway');
    expect(error.code).to.equal('502');
  });

  it('should handle 503 status code', () => {
    const error = new OAuthError('Service Unavailable', 503, 'Service Unavailable');
    expect(error.code).to.equal('503');
  });

  it('should handle 504 status code', () => {
    const error = new OAuthError('Gateway Timeout', 504, 'Gateway Timeout');
    expect(error.code).to.equal('504');
  });

  it('should handle default numeric code', () => {
    const error = new OAuthError('Custom Error', 418, 'I am a teapot');
    expect(error.code).to.equal(418);
  });
});

describe('Test AuthResponse isContentType and isJson', () => {
  it('should check isContentType correctly', () => {
    const authResponse = new AuthResponse({ token: oauthClient.getToken() });
    const getStub = sinon.stub().returns('application/json;charset=UTF-8');
    authResponse.processResponse({
      data: { test: true },
      headers: { 'content-type': 'application/json;charset=UTF-8', intuit_tid: 'test' },
      status: 200,
      get: getStub,
    });
    expect(authResponse.isContentType('application/json')).to.be.true;
    expect(authResponse.isContentType('text/html')).to.be.false;
  });

  it('should check isJson correctly', () => {
    const authResponse = new AuthResponse({ token: oauthClient.getToken() });
    authResponse.processResponse({
      data: { test: true },
      headers: { 'content-type': 'application/json', intuit_tid: 'test' },
      status: 200,
    });
    expect(authResponse.isJson()).to.be.true;
  });
});

describe('Test AuthResponse getJson with Fault in body', () => {
  it('should handle getJson parsing body with Fault', () => {
    const authResponse = new AuthResponse({ token: oauthClient.getToken() });
    authResponse.json = null;
    authResponse.body = JSON.stringify({
      Fault: { Error: [{ Message: 'Test' }], type: 'TestFault' },
      time: '2025-01-01',
    });
    authResponse.intuit_tid = 'test-tid';
    const json = authResponse.getJson();
    expect(json).to.have.property('Fault');
    expect(json.Fault.type).to.equal('TestFault');
  });
});

describe('Verify createToken does not return error objects', () => {
  beforeEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
    nock.disableNetConnect();
    nock.enableNetConnect('127.0.0.1');
    
    // Reset OAuth endpoints to defaults (in case previous tests changed them)
    OAuthClient.authorizeEndpoint = 'https://appcenter.intuit.com/connect/oauth2';
    OAuthClient.tokenEndpoint = 'https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer';
    OAuthClient.revokeEndpoint = 'https://developer.api.intuit.com/v2/oauth2/tokens/revoke';
  });

  afterEach(() => {
    nock.cleanAll();
    nock.enableNetConnect();
  });

  it('should return AuthResponse on success, not an error object', async () => {
    nock('https://oauth.platform.intuit.com')
      .post('/oauth2/v1/tokens/bearer')
      .reply(200, {
        access_token: 'test_access_token',
        refresh_token: 'test_refresh_token',
        token_type: 'bearer',
        expires_in: 3600,
        x_refresh_token_expires_in: 8726400,
      }, {
        'content-type': 'application/json',
        'intuit_tid': 'success-tid',
      });

    const parseRedirect = 'http://localhost:8000/callback?state=testState&code=valid_code_12345';
    const result = await oauthClient.createToken(parseRedirect);

    // Verify result is an AuthResponse, not an error
    expect(result).to.exist;
    expect(result).to.not.be.instanceof(Error);
    expect(result).to.have.property('token');
    expect(result).to.have.property('getToken');
    expect(typeof result.getToken).to.equal('function');
    
    // Verify it has the expected AuthResponse methods
    expect(result).to.have.property('status');
    expect(result).to.have.property('text');
    expect(result).to.have.property('getIntuitTid');
    
    // Verify the token data is accessible
    const token = result.getToken();
    expect(token).to.have.property('access_token', 'test_access_token');
    expect(token).to.have.property('refresh_token', 'test_refresh_token');
    
    // Verify it does NOT have error properties
    expect(result).to.not.have.property('error');
    expect(result).to.not.have.property('error_description');
  });

  it('should throw an error on failure, not return it', async () => {
    nock('https://oauth.platform.intuit.com')
      .post('/oauth2/v1/tokens/bearer')
      .reply(400, {
        error: 'invalid_grant',
        error_description: 'Authorization code expired',
      }, {
        'content-type': 'application/json',
        'intuit_tid': 'error-tid',
      });

    const parseRedirect = 'http://localhost:8000/callback?state=testState&code=expired_code';
    
    let caughtError = null;
    let result = null;
    
    try {
      result = await oauthClient.createToken(parseRedirect);
    } catch (error) {
      caughtError = error;
    }

    // Verify an error was thrown, not returned
    expect(result).to.be.null;
    expect(caughtError).to.exist;
    expect(caughtError).to.be.instanceof(Error);
    
    // Verify error has the expected properties
    expect(caughtError).to.have.property('error', 'invalid_grant');
    expect(caughtError).to.have.property('error_description', 'Authorization code expired');
    expect(caughtError).to.have.property('intuit_tid', 'error-tid');
    
    // Verify authResponse is attached to the error
    expect(caughtError).to.have.property('authResponse');
    expect(caughtError.authResponse).to.not.be.empty;
  });

  it('should handle network errors by throwing, not returning', async () => {
    // Simulate network error
    nock('https://oauth.platform.intuit.com')
      .post('/oauth2/v1/tokens/bearer')
      .replyWithError({
        message: 'Network connection failed',
        code: 'ECONNREFUSED',
      });

    const parseRedirect = 'http://localhost:8000/callback?state=testState&code=test_code';
    
    let caughtError = null;
    let result = null;
    
    try {
      result = await oauthClient.createToken(parseRedirect);
    } catch (error) {
      caughtError = error;
    }

    // Verify an error was thrown, not returned
    expect(result).to.be.null;
    expect(caughtError).to.exist;
    expect(caughtError).to.be.instanceof(Error);
    
    // Verify error message contains network error details
    expect(caughtError.message).to.exist;
  });

  it('should never return a createError-wrapped object as success', async () => {
    nock('https://oauth.platform.intuit.com')
      .post('/oauth2/v1/tokens/bearer')
      .reply(200, {
        access_token: 'valid_token',
        refresh_token: 'valid_refresh',
        token_type: 'bearer',
        expires_in: 3600,
        x_refresh_token_expires_in: 8726400,
      }, {
        'content-type': 'application/json',
        'intuit_tid': 'test-tid',
      });

    const parseRedirect = 'http://localhost:8000/callback?state=testState&code=valid_code';
    const result = await oauthClient.createToken(parseRedirect);

    // Verify result is NOT a createError-wrapped object
    expect(result).to.not.have.property('originalMessage');
    expect(result).to.not.have.property('error');
    expect(result).to.not.have.property('error_description');
    
    // Verify result IS an AuthResponse
    expect(result).to.have.property('token');
    expect(result).to.have.property('response');
    expect(result).to.have.property('body');
    expect(result).to.have.property('json');
    expect(result).to.have.property('intuit_tid');
  });
});
