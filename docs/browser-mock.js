(function (global) {
  'use strict';

  function base64UrlFromBytes(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function base64UrlFromString(str) {
    return base64UrlFromBytes(new TextEncoder().encode(str));
  }

  function decodeBase64UrlToString(b64u) {
    const normalized = String(b64u || '').replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    const bin = atob(normalized + pad);
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  }

  function randomBase64Url(lenBytes = 24) {
    const arr = new Uint8Array(lenBytes);
    crypto.getRandomValues(arr);
    return base64UrlFromBytes(arr);
  }

  function randomHex(lenBytes = 8) {
    const arr = new Uint8Array(lenBytes);
    crypto.getRandomValues(arr);
    return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  async function sha256Bytes(text) {
    const data = new TextEncoder().encode(String(text));
    const digest = await crypto.subtle.digest('SHA-256', data);
    return new Uint8Array(digest);
  }

  async function sha256Base64Url(text) {
    return base64UrlFromBytes(await sha256Bytes(text));
  }

  async function sha256Hex(text) {
    const bytes = await sha256Bytes(text);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  async function sha256Base64(text) {
    const bytes = await sha256Bytes(text);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  function generateUserCode() {
    const chars = 'BCDFGHJKLMNPQRSTVWXZ';
    const pick = (n) => {
      const rnd = new Uint8Array(n);
      crypto.getRandomValues(rnd);
      return Array.from(rnd, (x) => chars[x % chars.length]).join('');
    };
    return `${pick(4)}-${pick(4)}`;
  }

  /**
   * Simulador OAuth 2.0 100% en el navegador (Web Crypto API HS256).
   * Permite practicar todos los flujos de forma fiel tanto en GitHub Pages como offline.
   */
  class BrowserOAuthMock {
    constructor() {
      this.clientId = 'cli_1e8abd8695bcaafb';
      this.ephemeralClientSecret = `mock_sec_${randomHex(8)}`;
      this.ephemeralUsername = 'estudiante.grupo5';
      this.ephemeralPassword = `lab_${randomHex(5)}`;
      this.keyId = `browser-hs256-${randomHex(3)}`;
      this.hmacKeyPromise = crypto.subtle.generateKey(
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign', 'verify']
      );

      this.authCodes = new Map();
      this.refreshTokens = new Map();
      this.deviceCodes = new Map();
      this.revokedJtis = new Set();
      this.expiredJtis = new Set();
      this.issuedByCode = new Map();
    }

    getMeta() {
      return {
        clientId: this.clientId,
        ephemeralClientSecret: this.ephemeralClientSecret,
        ephemeralUsername: this.ephemeralUsername,
        ephemeralPassword: this.ephemeralPassword,
      };
    }

    async signJwt(payload, ttlSeconds = 120) {
      const now = Math.floor(Date.now() / 1000);
      const jti = `tok_${randomHex(6)}`;
      const header = { alg: 'HS256', typ: 'JWT', kid: this.keyId };
      const fullPayload = {
        iss: 'https://mock-as.oauth-dss.local',
        aud: 'https://mock-rs.oauth-dss.local',
        iat: now,
        exp: now + ttlSeconds,
        jti,
        ...payload,
      };
      const data = `${base64UrlFromString(JSON.stringify(header))}.${base64UrlFromString(JSON.stringify(fullPayload))}`;
      const key = await this.hmacKeyPromise;
      const sigBuf = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
      const sig = base64UrlFromBytes(new Uint8Array(sigBuf));
      return { token: `${data}.${sig}`, jti, payload: fullPayload };
    }

    async verifyJwt(token) {
      if (!token || typeof token !== 'string') {
        return { valid: false, error: 'invalid_token', description: 'Falta token Bearer.' };
      }
      const parts = token.split('.');
      if (parts.length !== 3) {
        return { valid: false, error: 'invalid_token', description: 'Formato JWT inválido.' };
      }
      const [h, p, s] = parts;
      const key = await this.hmacKeyPromise;
      const expectedBuf = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${h}.${p}`));
      const expected = base64UrlFromBytes(new Uint8Array(expectedBuf));
      if (s !== expected) {
        return { valid: false, error: 'invalid_token', description: 'Firma JWT inválida.' };
      }
      let payload;
      try {
        payload = JSON.parse(decodeBase64UrlToString(p));
      } catch {
        return { valid: false, error: 'invalid_token', description: 'Payload JWT ilegible.' };
      }
      if (this.revokedJtis.has(payload.jti)) {
        return { valid: false, error: 'invalid_token', description: 'Token revocado por detección de replay/reuso.' };
      }
      if (this.expiredJtis.has(payload.jti)) {
        return { valid: false, error: 'invalid_token', description: 'The access token expired (expiración simulada).' };
      }
      const now = Math.floor(Date.now() / 1000);
      if (typeof payload.exp === 'number' && payload.exp <= now) {
        return { valid: false, error: 'invalid_token', description: 'The access token expired.' };
      }
      return { valid: true, payload };
    }

    async issueBundle({ sub, clientId, scope, grantType, includeRefresh = true, familyId = null, sourceCode = null }) {
      const ttl = 120;
      const { token: accessToken, jti } = await this.signJwt(
        { sub, client_id: clientId, scope, grant_type: grantType, group: 'Grupo 5' },
        ttl
      );
      if (sourceCode) {
        const list = this.issuedByCode.get(sourceCode) || [];
        list.push(jti);
        this.issuedByCode.set(sourceCode, list);
      }
      const out = {
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: ttl,
        scope,
      };
      if (includeRefresh) {
        const rt = `rt_${randomBase64Url(20)}`;
        const fam = familyId || `fam_${randomHex(4)}`;
        this.refreshTokens.set(rt, {
          token: rt,
          familyId: fam,
          sub,
          clientId,
          scope,
          used: false,
          revoked: false,
          accessJti: jti,
          expiresAt: Date.now() + 3600 * 1000,
        });
        out.refresh_token = rt;
      }
      return out;
    }

    revokeFamily(familyId) {
      for (const rec of this.refreshTokens.values()) {
        if (rec.familyId === familyId) {
          rec.revoked = true;
          if (rec.accessJti) this.revokedJtis.add(rec.accessJti);
        }
      }
    }

    validateAuthorizeParams(params) {
      const clientId = params.get('client_id') || '';
      const redirectUri = params.get('redirect_uri') || '';
      const responseType = params.get('response_type') || '';
      const allowedRedirects = new Set([
        'https://www.tryhackme.com',
        `${window.location.origin}${window.location.pathname.replace(/[^/]*$/, '')}callback.html`,
        `${window.location.origin}/callback`,
        'http://localhost:3000/callback',
        'http://localhost:3001/callback',
        'http://localhost:3002/callback',
        'http://localhost:3005/callback',
      ]);
      if (clientId !== this.clientId) {
        return { ok: false, error: 'unauthorized_client', description: `client_id desconocido: ${clientId}` };
      }
      if (!redirectUri || !allowedRedirects.has(redirectUri)) {
        return {
          ok: false,
          error: 'invalid_request',
          description: `redirect_uri no registrada exactamente (${redirectUri}).`,
        };
      }
      if (!['code', 'token'].includes(responseType)) {
        return {
          ok: false,
          error: 'unsupported_response_type',
          description: `response_type '${responseType}' no soportado.`,
        };
      }
      return { ok: true };
    }

    async authorizeDecision(params, decision) {
      const check = this.validateAuthorizeParams(params);
      if (!check.ok) {
        return {
          status: 400,
          statusText: 'Bad Request',
          headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
          json: { error: check.error, error_description: check.description },
        };
      }
      const redirectUri = params.get('redirect_uri');
      const responseType = params.get('response_type');
      const scope = params.get('scope') || 'profile:read products:read';
      const state = params.get('state') || '';
      const codeChallenge = params.get('code_challenge') || '';
      const codeChallengeMethod = params.get('code_challenge_method') || '';
      const target = new URL(redirectUri);

      if (decision !== 'approve') {
        if (responseType === 'token') {
          const f = new URLSearchParams({ error: 'access_denied' });
          if (state) f.set('state', state);
          target.hash = f.toString();
        } else {
          target.searchParams.set('error', 'access_denied');
          if (state) target.searchParams.set('state', state);
        }
        return {
          status: 302,
          statusText: 'Found',
          headers: { location: target.toString(), 'cache-control': 'no-store' },
          redirectUrl: target.toString(),
          queryParams: Object.fromEntries(target.searchParams.entries()),
          fragmentParams: Object.fromEntries(new URLSearchParams(target.hash.replace(/^#/, '')).entries()),
        };
      }

      if (responseType === 'token') {
        const bundle = await this.issueBundle({
          sub: this.ephemeralUsername,
          clientId: this.clientId,
          scope,
          grantType: 'implicit',
          includeRefresh: false,
        });
        const frag = new URLSearchParams({
          access_token: bundle.access_token,
          token_type: 'Bearer',
          expires_in: String(bundle.expires_in),
          scope: bundle.scope,
        });
        if (state) frag.set('state', state);
        target.hash = frag.toString();
        return {
          status: 302,
          statusText: 'Found',
          headers: {
            location: target.toString(),
            'cache-control': 'no-store',
            'x-oauth-warning': 'Implicit flow is deprecated in OAuth 2.1 / RFC 9700',
          },
          redirectUrl: target.toString(),
          queryParams: {},
          fragmentParams: Object.fromEntries(frag.entries()),
        };
      }

      const code = `ac_${randomBase64Url(16)}`;
      this.authCodes.set(code, {
        code,
        clientId: this.clientId,
        redirectUri,
        scope,
        sub: this.ephemeralUsername,
        codeChallenge: codeChallenge || null,
        codeChallengeMethod: codeChallengeMethod || (codeChallenge ? 'plain' : null),
        used: false,
        expiresAt: Date.now() + 180 * 1000,
      });
      target.searchParams.set('code', code);
      if (state) target.searchParams.set('state', state);
      return {
        status: 302,
        statusText: 'Found',
        headers: { location: target.toString(), 'cache-control': 'no-store' },
        redirectUrl: target.toString(),
        queryParams: Object.fromEntries(target.searchParams.entries()),
        fragmentParams: {},
      };
    }

    async deviceAuthorization(params) {
      const clientId = params.get('client_id') || '';
      const scope = params.get('scope') || 'profile:read products:read';
      if (clientId !== this.clientId) {
        return {
          status: 400,
          statusText: 'Bad Request',
          headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
          json: { error: 'invalid_client', error_description: 'client_id inválido.' },
        };
      }
      const deviceCode = `dc_${randomBase64Url(18)}`;
      const userCode = generateUserCode();
      const verificationUri = `${window.location.origin}${window.location.pathname}#device-verify`;
      this.deviceCodes.set(deviceCode, {
        deviceCode,
        userCode,
        clientId,
        scope,
        status: 'pending',
        interval: 5,
        lastPollAt: 0,
        expiresAt: Date.now() + 300 * 1000,
      });
      return {
        status: 200,
        statusText: 'OK',
        headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
        json: {
          device_code: deviceCode,
          user_code: userCode,
          verification_uri: verificationUri,
          verification_uri_complete: `${verificationUri}?user_code=${encodeURIComponent(userCode)}`,
          expires_in: 300,
          interval: 5,
        },
      };
    }

    approveDeviceCode(userCode, decision) {
      const norm = String(userCode || '').trim().toUpperCase();
      for (const rec of this.deviceCodes.values()) {
        if (rec.userCode === norm && rec.expiresAt > Date.now()) {
          rec.status = decision === 'approve' ? 'approved' : 'denied';
          return { ok: true, status: rec.status };
        }
      }
      return { ok: false, error: 'user_code inválido o expirado.' };
    }

    parseClientAuth(headers, params) {
      const auth = headers.Authorization || headers.authorization || '';
      if (auth.startsWith('Basic ')) {
        try {
          const decoded = atob(auth.slice(6).trim());
          const idx = decoded.indexOf(':');
          if (idx !== -1) {
            return {
              clientId: decoded.slice(0, idx),
              clientSecret: decoded.slice(idx + 1),
              method: 'basic',
            };
          }
        } catch {
          return { clientId: '', clientSecret: '', method: 'invalid' };
        }
      }
      return {
        clientId: params.get('client_id') || '',
        clientSecret: params.get('client_secret') || '',
        method: params.get('client_secret') ? 'post' : 'none',
      };
    }

    async tokenEndpoint(headers, bodyStr) {
      const params = new URLSearchParams(bodyStr || '');
      const grantType = params.get('grant_type') || '';
      const clientAuth = this.parseClientAuth(headers || {}, params);
      const baseHeaders = {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        pragma: 'no-cache',
      };

      if (grantType === 'authorization_code') {
        const code = params.get('code') || '';
        const redirectUri = params.get('redirect_uri') || '';
        const verifier = params.get('code_verifier') || '';
        const rec = this.authCodes.get(code);
        if (!rec) {
          return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'invalid_grant', error_description: 'authorization_code desconocido o inválido.' } };
        }
        if (rec.used) {
          (this.issuedByCode.get(code) || []).forEach((jti) => this.revokedJtis.add(jti));
          return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'invalid_grant', error_description: 'Replay detectado: authorization_code ya fue usado. Tokens previos revocados (RFC 6749 §4.1.2).' } };
        }
        if (Date.now() > rec.expiresAt) {
          return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'invalid_grant', error_description: 'authorization_code expirado.' } };
        }
        if (rec.clientId !== clientAuth.clientId) {
          return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'invalid_grant', error_description: 'client_id no coincide.' } };
        }
        if (rec.redirectUri !== redirectUri) {
          return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'invalid_grant', error_description: 'redirect_uri no coincide exactamente con /authorize.' } };
        }
        if (rec.codeChallenge) {
          if (!verifier) {
            return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'invalid_grant', error_description: 'Falta code_verifier para PKCE.' } };
          }
          const computed = rec.codeChallengeMethod === 'S256' ? await sha256Base64Url(verifier) : verifier;
          if (computed !== rec.codeChallenge) {
            return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'invalid_grant', error_description: 'PKCE verification failed: SHA-256(code_verifier) no coincide con code_challenge.' } };
          }
        } else if (clientAuth.clientSecret && clientAuth.clientSecret !== this.ephemeralClientSecret) {
          return { status: 401, statusText: 'Unauthorized', headers: baseHeaders, json: { error: 'invalid_client', error_description: 'client_secret inválido.' } };
        }
        rec.used = true;
        const bundle = await this.issueBundle({
          sub: rec.sub,
          clientId: rec.clientId,
          scope: rec.scope,
          grantType: rec.codeChallenge ? 'authorization_code+pkce' : 'authorization_code',
          includeRefresh: true,
          sourceCode: code,
        });
        return { status: 200, statusText: 'OK', headers: baseHeaders, json: bundle };
      }

      if (grantType === 'refresh_token') {
        const rt = params.get('refresh_token') || '';
        const rec = this.refreshTokens.get(rt);
        if (!rec) {
          return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'invalid_grant', error_description: 'refresh_token desconocido.' } };
        }
        if (rec.used || rec.revoked) {
          this.revokeFamily(rec.familyId);
          return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'invalid_grant', error_description: 'Reuso de refresh_token detectado. Toda la familia de tokens ha sido revocada.' } };
        }
        rec.used = true;
        const bundle = await this.issueBundle({
          sub: rec.sub,
          clientId: rec.clientId,
          scope: rec.scope,
          grantType: 'refresh_token',
          includeRefresh: true,
          familyId: rec.familyId,
        });
        return { status: 200, statusText: 'OK', headers: baseHeaders, json: bundle };
      }

      if (grantType === 'client_credentials') {
        if (clientAuth.clientId !== this.clientId || clientAuth.clientSecret !== this.ephemeralClientSecret) {
          return {
            status: 401,
            statusText: 'Unauthorized',
            headers: { ...baseHeaders, 'www-authenticate': 'Basic realm="OAuth2-Lab-Mock"' },
            json: { error: 'invalid_client', error_description: 'Autenticación de cliente fallida. Usa el client_secret efímero mostrado en el banner del simulador.' },
          };
        }
        const scope = params.get('scope') || 'profile:read products:read';
        const bundle = await this.issueBundle({
          sub: `service:${this.clientId}`,
          clientId: this.clientId,
          scope,
          grantType: 'client_credentials',
          includeRefresh: false,
        });
        return { status: 200, statusText: 'OK', headers: baseHeaders, json: bundle };
      }

      if (grantType === 'urn:ietf:params:oauth:grant-type:device_code') {
        const dc = params.get('device_code') || '';
        const rec = this.deviceCodes.get(dc);
        if (!rec) {
          return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'invalid_grant', error_description: 'device_code desconocido.' } };
        }
        const now = Date.now();
        if (rec.status === 'pending') {
          if (rec.lastPollAt && now - rec.lastPollAt < Math.max(2500, (rec.interval - 2) * 1000)) {
            rec.interval += 5;
            rec.lastPollAt = now;
            return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'slow_down', error_description: `Polling demasiado rápido. Espera ${rec.interval}s.`, interval: rec.interval } };
          }
          rec.lastPollAt = now;
          return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'authorization_pending', error_description: 'El usuario aún no autoriza el código en verification_uri.' } };
        }
        if (rec.status === 'denied') {
          this.deviceCodes.delete(dc);
          return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'access_denied', error_description: 'El usuario denegó el dispositivo.' } };
        }
        this.deviceCodes.delete(dc);
        const bundle = await this.issueBundle({
          sub: this.ephemeralUsername,
          clientId: rec.clientId,
          scope: rec.scope,
          grantType: 'urn:ietf:params:oauth:grant-type:device_code',
          includeRefresh: true,
        });
        return { status: 200, statusText: 'OK', headers: baseHeaders, json: bundle };
      }

      if (grantType === 'password') {
        const u = params.get('username') || '';
        const p = params.get('password') || '';
        if (u !== this.ephemeralUsername || p !== this.ephemeralPassword) {
          return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'invalid_grant', error_description: 'Credenciales inválidas. Usa el usuario/contraseña efímeros del simulador.' } };
        }
        const scope = params.get('scope') || 'profile:read products:read';
        const bundle = await this.issueBundle({
          sub: u,
          clientId: this.clientId,
          scope,
          grantType: 'password',
          includeRefresh: true,
        });
        return {
          status: 200,
          statusText: 'OK',
          headers: {
            ...baseHeaders,
            deprecation: 'true',
            'x-oauth-warning': 'Resource Owner Password Credentials is removed in OAuth 2.1',
          },
          json: bundle,
        };
      }

      return { status: 400, statusText: 'Bad Request', headers: baseHeaders, json: { error: 'unsupported_grant_type', error_description: `grant_type '${grantType}' no soportado.` } };
    }

    async expireToken(token) {
      const v = await this.verifyJwt(token);
      if (!v.valid) {
        return { status: 400, statusText: 'Bad Request', headers: { 'content-type': 'application/json' }, json: { error: 'invalid_token', error_description: 'Token ya inválido.' } };
      }
      this.expiredJtis.add(v.payload.jti);
      return {
        status: 200,
        statusText: 'OK',
        headers: { 'content-type': 'application/json' },
        json: { status: 'expired_simulated', jti: v.payload.jti, message: 'Token marcado como expirado. El siguiente GET devolverá 401 Unauthorized.' },
      };
    }

    async resourceEndpoint(path, headers) {
      const auth = headers?.Authorization || headers?.authorization || '';
      const baseHeaders = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' };
      if (!auth.startsWith('Bearer ')) {
        return {
          status: 401,
          statusText: 'Unauthorized',
          headers: { ...baseHeaders, 'www-authenticate': 'Bearer realm="OAuth2-Lab-RS"' },
          json: { error: 'invalid_token', error_description: 'Falta header Authorization: Bearer <access_token>.' },
        };
      }
      const token = auth.slice(7).trim();
      const v = await this.verifyJwt(token);
      if (!v.valid) {
        return {
          status: 401,
          statusText: 'Unauthorized',
          headers: { ...baseHeaders, 'www-authenticate': `Bearer realm="OAuth2-Lab-RS", error="${v.error}", error_description="${v.description}"` },
          json: { error: v.error, error_description: v.description },
        };
      }
      const scopes = String(v.payload.scope || '').split(/\s+/).filter(Boolean);
      const required = path.includes('profile') ? 'profile:read' : 'products:read';
      if (!scopes.includes(required)) {
        return {
          status: 403,
          statusText: 'Forbidden',
          headers: { ...baseHeaders, 'www-authenticate': `Bearer realm="OAuth2-Lab-RS", error="insufficient_scope", scope="${required}"` },
          json: { error: 'insufficient_scope', error_description: `Falta el scope requerido '${required}'.`, required_scope: required, token_scopes: scopes },
        };
      }
      if (path.includes('profile')) {
        return {
          status: 200,
          statusText: 'OK',
          headers: baseHeaders,
          json: {
            source: 'in-browser-mock-rs',
            subject: v.payload.sub,
            client_id: v.payload.client_id,
            group: 'Grupo 5',
            grant_type: v.payload.grant_type,
            scopes,
            profile: { full_name: 'Estudiante DSS OAuth 2.0', role: 'Security Engineer', email: 'grupo5@lab.local' },
          },
        };
      }
      return {
        status: 200,
        statusText: 'OK',
        headers: baseHeaders,
        json: {
          source: 'in-browser-mock-rs',
          client_id: v.payload.client_id,
          scopes,
          products: [
            { id: 'PRD-101', name: 'FIDO2 Hardware Security Key', price_usd: 55 },
            { id: 'PRD-102', name: 'OAuth 2.1 Audit Toolkit', price_usd: 149 },
            { id: 'PRD-103', name: 'Zero-Trust Lab License', price_usd: 0 },
          ],
        },
      };
    }
  }

  global.OAuthHubCrypto = {
    base64UrlFromBytes,
    base64UrlFromString,
    decodeBase64UrlToString,
    randomBase64Url,
    sha256Base64Url,
    sha256Hex,
    sha256Base64,
  };
  global.BrowserOAuthMock = BrowserOAuthMock;
})(window);
