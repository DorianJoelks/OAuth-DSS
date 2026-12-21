'use strict';

const crypto = require('node:crypto');

function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(str) {
  const normalized = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, 'base64').toString('utf8');
}

function sha256Base64Url(value) {
  const hash = crypto.createHash('sha256').update(String(value), 'utf8').digest();
  return base64UrlEncode(hash);
}

function randomToken(bytes = 24) {
  return base64UrlEncode(crypto.randomBytes(bytes));
}

function generateUserCode() {
  const alphabet = 'BCDFGHJKLMNPQRSTVWXZ';
  const pick = (n) => {
    let out = '';
    for (let i = 0; i < n; i++) {
      out += alphabet[crypto.randomInt(0, alphabet.length)];
    }
    return out;
  };
  return `${pick(4)}-${pick(4)}`;
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Simulador educativo de Authorization Server + Resource Server OAuth 2.0.
 * - Genera llaves de firma HS256 y credenciales efímeras en memoria al arrancar (sin secretos hardcodeados).
 * - Valida PKCE S256, redirect_uri exacta, single-use authorization_code, rotación + reuso de refresh_token,
 *   device code polling (authorization_pending / slow_down) y scopes en /api/profile y /api/products.
 */
function createMockOAuthServer(envConfig) {
  const signingKey = crypto.randomBytes(32);
  const keyId = `lab-hs256-${crypto.randomBytes(4).toString('hex')}`;

  // Credenciales efímeras solo para el simulador local en memoria
  const ephemeralConfidentialSecret =
    envConfig.clientSecret || `mock_sec_${crypto.randomBytes(10).toString('hex')}`;
  const ephemeralDemoUsername = 'estudiante.grupo5';
  const ephemeralDemoPassword = `lab_${crypto.randomBytes(6).toString('hex')}`;

  const allowedClients = new Map([
    [
      envConfig.clientId,
      {
        client_id: envConfig.clientId,
        name: 'Grupo 5 — Cliente del Taller',
        type: envConfig.clientSecret ? 'confidential' : 'public',
        client_secret: ephemeralConfidentialSecret,
        allowedRedirectUris: new Set([
          envConfig.redirectUri,
          'https://www.tryhackme.com',
          envConfig.localCallbackUri,
          `http://127.0.0.1:${envConfig.port}/callback`,
        ]),
        allowedScopes: ['profile:read', 'products:read', 'offline_access'],
      },
    ],
  ]);

  const authCodes = new Map();
  const refreshTokens = new Map();
  const deviceCodes = new Map();
  const revokedJtis = new Set();
  const forcedExpiredJtis = new Set();
  const issuedTokensByCode = new Map();

  function signJwt(payload, ttlSeconds) {
    const now = Math.floor(Date.now() / 1000);
    const jti = `tok_${crypto.randomBytes(10).toString('hex')}`;
    const header = { alg: 'HS256', typ: 'JWT', kid: keyId };
    const fullPayload = {
      iss: `http://localhost:${envConfig.port}/mock/as`,
      aud: `http://localhost:${envConfig.port}/mock/rs`,
      iat: now,
      exp: now + ttlSeconds,
      jti,
      ...payload,
    };

    const encodedHeader = base64UrlEncode(JSON.stringify(header));
    const encodedPayload = base64UrlEncode(JSON.stringify(fullPayload));
    const data = `${encodedHeader}.${encodedPayload}`;
    const sig = base64UrlEncode(
      crypto.createHmac('sha256', signingKey).update(data).digest()
    );
    return { token: `${data}.${sig}`, jti, payload: fullPayload };
  }

  function verifyJwt(token) {
    if (!token || typeof token !== 'string') {
      return { valid: false, error: 'invalid_token', description: 'Token ausente.' };
    }
    const parts = token.split('.');
    if (parts.length !== 3) {
      return { valid: false, error: 'invalid_token', description: 'Formato JWT inválido.' };
    }
    const [h, p, s] = parts;
    const expectedSig = base64UrlEncode(
      crypto.createHmac('sha256', signingKey).update(`${h}.${p}`).digest()
    );
    const sigBuf = Buffer.from(s);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return { valid: false, error: 'invalid_token', description: 'Firma JWT inválida.' };
    }

    let payload;
    try {
      payload = JSON.parse(base64UrlDecode(p));
    } catch {
      return { valid: false, error: 'invalid_token', description: 'Payload JWT ilegible.' };
    }

    if (revokedJtis.has(payload.jti)) {
      return {
        valid: false,
        error: 'invalid_token',
        description: 'Token revocado (detección de reuso o revocación explícita).',
      };
    }

    if (forcedExpiredJtis.has(payload.jti)) {
      return {
        valid: false,
        error: 'invalid_token',
        description: 'The access token expired (expiración simulada para práctica de refresh).',
      };
    }

    const now = Math.floor(Date.now() / 1000);
    if (typeof payload.exp === 'number' && payload.exp <= now) {
      return {
        valid: false,
        error: 'invalid_token',
        description: 'The access token expired.',
      };
    }

    return { valid: true, payload };
  }

  function issueTokenBundle({
    sub,
    clientId,
    scope,
    grantType,
    includeRefresh = true,
    familyId = null,
    ttlOverride = null,
    sourceCode = null,
  }) {
    const ttl = Number.isFinite(ttlOverride) ? ttlOverride : envConfig.mockAccessTokenTtl;
    const { token: accessToken, jti } = signJwt(
      {
        sub,
        client_id: clientId,
        scope,
        grant_type: grantType,
        group: 'Grupo 5',
      },
      ttl
    );

    if (sourceCode) {
      const list = issuedTokensByCode.get(sourceCode) || [];
      list.push(jti);
      issuedTokensByCode.set(sourceCode, list);
    }

    const response = {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: ttl,
      scope,
    };

    if (includeRefresh) {
      const rt = `rt_${randomToken(24)}`;
      const family = familyId || `fam_${randomToken(8)}`;
      refreshTokens.set(rt, {
        token: rt,
        familyId: family,
        sub,
        clientId,
        scope,
        used: false,
        revoked: false,
        accessJti: jti,
        expiresAt: Date.now() + envConfig.mockRefreshTokenTtl * 1000,
      });
      response.refresh_token = rt;
    }

    return response;
  }

  function revokeFamily(familyId) {
    for (const record of refreshTokens.values()) {
      if (record.familyId === familyId) {
        record.revoked = true;
        if (record.accessJti) revokedJtis.add(record.accessJti);
      }
    }
  }

  function sendJson(res, statusCode, data, extraHeaders = {}) {
    const body = JSON.stringify(data, null, 2);
    res.writeHead(statusCode, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      Pragma: 'no-cache',
      ...extraHeaders,
    });
    res.end(body);
  }

  function sendHtml(res, statusCode, html) {
    res.writeHead(statusCode, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      Pragma: 'no-cache',
    });
    res.end(html);
  }

  function parseClientAuth(req, params) {
    const authHeader = req.headers.authorization || '';
    if (authHeader.startsWith('Basic ')) {
      try {
        const decoded = Buffer.from(authHeader.slice(6).trim(), 'base64').toString('utf8');
        const sep = decoded.indexOf(':');
        if (sep !== -1) {
          return {
            clientId: decodeURIComponent(decoded.slice(0, sep)),
            clientSecret: decodeURIComponent(decoded.slice(sep + 1)),
            method: 'client_secret_basic',
          };
        }
      } catch {
        return { clientId: '', clientSecret: '', method: 'invalid_basic' };
      }
    }
    return {
      clientId: params.get('client_id') || '',
      clientSecret: params.get('client_secret') || '',
      method: params.get('client_secret') ? 'client_secret_post' : 'none',
    };
  }

  function renderConsentPage(query, client) {
    const responseType = query.get('response_type') || 'code';
    const scope = query.get('scope') || envConfig.scopes;
    const redirectUri = query.get('redirect_uri') || '';
    const state = query.get('state') || '';
    const codeChallenge = query.get('code_challenge') || '';
    const codeChallengeMethod = query.get('code_challenge_method') || '';
    const isImplicit = responseType === 'token';

    const scopeBadges = scope
      .split(/\s+/)
      .filter(Boolean)
      .map((s) => `<span class="badge">${escapeHtml(s)}</span>`)
      .join(' ');

    return `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Mock Authorization Server — Consentimiento OAuth 2.0</title>
  <style>
    body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #0f172a; color: #e2e8f0; display: grid; place-items: center; min-height: 100vh; margin: 0; padding: 1rem; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; max-width: 560px; width: 100%; padding: 1.5rem; box-shadow: 0 20px 50px rgba(0,0,0,.45); }
    .pill { display: inline-block; font-size: .75rem; font-weight: 700; padding: .2rem .6rem; border-radius: 999px; background: #0ea5e9; color: #082f49; }
    .warn { background: rgba(245, 158, 11, .15); border: 1px solid #f59e0b; color: #fde68a; padding: .75rem; border-radius: 10px; font-size: .88rem; margin: 1rem 0; }
    .kv { background: #0f172a; border: 1px solid #334155; border-radius: 10px; padding: .9rem; font-size: .86rem; line-height: 1.55; margin: 1rem 0; word-break: break-all; }
    .kv strong { color: #93c5fd; }
    .badge { display: inline-block; background: #334155; color: #f8fafc; padding: .15rem .5rem; border-radius: 6px; font-family: ui-monospace, monospace; font-size: .8rem; margin-right: .3rem; }
    .actions { display: flex; gap: .75rem; margin-top: 1.25rem; }
    button { flex: 1; padding: .75rem 1rem; border-radius: 10px; border: none; font-weight: 700; cursor: pointer; font-size: .95rem; }
    .approve { background: #22c55e; color: #052e16; }
    .deny { background: #334155; color: #f8fafc; }
    code { font-family: ui-monospace, monospace; color: #7dd3fc; }
  </style>
</head>
<body>
  <div class="card">
    <span class="pill">SIMULADOR LOCAL — AUTHORIZATION SERVER</span>
    <h1 style="margin:.7rem 0 .25rem;font-size:1.3rem;">Autorizar acceso a ${escapeHtml(client.name)}</h1>
    <p style="margin:0;color:#94a3b8;font-size:.92rem;">Sesión simulada de Resource Owner: <code>${escapeHtml(ephemeralDemoUsername)}</code></p>
    ${
      isImplicit
        ? `<div class="warn"><strong>Flujo Implicit (Deprecado):</strong> Al aprobar, este servidor emitirá un <code>302 Found</code> con el <code>access_token</code> directamente en el fragmento <code>#</code> de la URL. Observa en DevTools por qué esto expone el token.</div>`
        : ''
    }
    <div class="kv">
      <div><strong>client_id:</strong> <code>${escapeHtml(client.client_id)}</code></div>
      <div><strong>response_type:</strong> <code>${escapeHtml(responseType)}</code></div>
      <div><strong>redirect_uri:</strong> <code>${escapeHtml(redirectUri)}</code></div>
      <div><strong>state:</strong> <code>${escapeHtml(state || '(ausente — riesgo CSRF)')}</code></div>
      <div><strong>scopes:</strong> ${scopeBadges}</div>
      ${
        codeChallenge
          ? `<div><strong>PKCE code_challenge (${escapeHtml(codeChallengeMethod || 'plain')}):</strong> <code>${escapeHtml(codeChallenge)}</code></div>`
          : `<div><strong>PKCE:</strong> <code>no enviado</code></div>`
      }
    </div>
    <form method="POST" action="/mock/as/authorize/decision">
      <input type="hidden" name="client_id" value="${escapeHtml(client.client_id)}" />
      <input type="hidden" name="response_type" value="${escapeHtml(responseType)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}" />
      <input type="hidden" name="scope" value="${escapeHtml(scope)}" />
      <input type="hidden" name="state" value="${escapeHtml(state)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}" />
      <input type="hidden" name="code_challenge_method" value="${escapeHtml(codeChallengeMethod)}" />
      <div class="actions">
        <button class="approve" type="submit" name="decision" value="approve">Aprobar y emitir redirección 302</button>
        <button class="deny" type="submit" name="decision" value="deny">Denegar acceso</button>
      </div>
    </form>
  </div>
</body>
</html>`;
  }

  function renderDevicePage(prefillCode = '', message = '', isError = false) {
    return `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Mock Authorization Server — Verificación de Dispositivo (RFC 8628)</title>
  <style>
    body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #0f172a; color: #e2e8f0; display: grid; place-items: center; min-height: 100vh; margin: 0; padding: 1rem; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; max-width: 480px; width: 100%; padding: 1.5rem; }
    .pill { display: inline-block; font-size: .75rem; font-weight: 700; padding: .2rem .6rem; border-radius: 999px; background: #a855f7; color: #faf5ff; }
    input { width: 100%; box-sizing: border-box; padding: .8rem; font-size: 1.35rem; letter-spacing: .16em; text-transform: uppercase; text-align: center; border-radius: 10px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-family: ui-monospace, monospace; margin: .8rem 0; }
    .actions { display: flex; gap: .7rem; }
    button { flex: 1; padding: .75rem; border-radius: 10px; border: none; font-weight: 700; cursor: pointer; }
    .approve { background: #22c55e; color: #052e16; }
    .deny { background: #475569; color: #f8fafc; }
    .msg { padding: .75rem; border-radius: 10px; margin-bottom: 1rem; font-size: .9rem; background: ${isError ? 'rgba(239,68,68,.18)' : 'rgba(34,197,94,.18)'}; border: 1px solid ${isError ? '#ef4444' : '#22c55e'}; }
  </style>
</head>
<body>
  <div class="card">
    <span class="pill">RFC 8628 — DEVICE VERIFICATION</span>
    <h1 style="font-size:1.3rem;margin:.7rem 0 .3rem;">Vincular dispositivo</h1>
    <p style="color:#94a3b8;font-size:.9rem;margin-top:0;">Ingresa el <code>user_code</code> que aparece en tu TV, consola o CLI.</p>
    ${message ? `<div class="msg">${escapeHtml(message)}</div>` : ''}
    <form method="POST" action="/mock/as/device">
      <input name="user_code" placeholder="XXXX-XXXX" value="${escapeHtml(prefillCode)}" required />
      <div class="actions">
        <button class="approve" type="submit" name="decision" value="approve">Autorizar dispositivo</button>
        <button class="deny" type="submit" name="decision" value="deny">Denegar</button>
      </div>
    </form>
  </div>
</body>
</html>`;
  }

  async function handle(req, res, parsedUrl, rawBody) {
    const pathname = parsedUrl.pathname;

    // 1. Metadata efímera del Mock (para mostrar en la UI del laboratorio en modo local)
    if (pathname === '/mock/info' && req.method === 'GET') {
      return sendJson(res, 200, {
        mode: 'local-mock',
        issuer: `http://localhost:${envConfig.port}/mock/as`,
        resource_server: `http://localhost:${envConfig.port}/mock/rs`,
        endpoints: {
          authorize: `/mock/as/authorize`,
          token: `/mock/as/token`,
          device_authorization: `/mock/as/device_authorization`,
          device_verification: `/mock/as/device`,
          expire_token: `/mock/as/expire`,
          profile: `/mock/rs/api/profile`,
          products: `/mock/rs/api/products`,
        },
        demo_runtime_credentials: {
          note: 'Generadas dinámicamente en memoria solo para esta sesión del simulador local.',
          client_id: envConfig.clientId,
          ephemeral_client_secret: ephemeralConfidentialSecret,
          ephemeral_ropc_username: ephemeralDemoUsername,
          ephemeral_ropc_password: ephemeralDemoPassword,
        },
      });
    }

    // 2. Endpoint auxiliar de laboratorio para simular expiración 401 inmediata de un access_token
    if (pathname === '/mock/as/expire' && req.method === 'POST') {
      let body = {};
      try {
        body = JSON.parse(rawBody || '{}');
      } catch {
        const p = new URLSearchParams(rawBody || '');
        body = { token: p.get('token') };
      }
      const verified = verifyJwt(body.token);
      if (!verified.valid) {
        return sendJson(res, 400, {
          error: 'invalid_token',
          error_description: 'El token ya es inválido o expiró.',
        });
      }
      forcedExpiredJtis.add(verified.payload.jti);
      return sendJson(res, 200, {
        status: 'expired_simulated',
        jti: verified.payload.jti,
        message: 'Token marcado como expirado en el Mock RS. La próxima llamada a /api/profile devolverá 401 Unauthorized.',
      });
    }

    // 3. GET /mock/as/authorize
    if (pathname === '/mock/as/authorize' && req.method === 'GET') {
      const q = parsedUrl.searchParams;
      const clientId = q.get('client_id') || '';
      const redirectUri = q.get('redirect_uri') || '';
      const responseType = q.get('response_type') || '';

      const client = allowedClients.get(clientId);
      if (!client) {
        return sendJson(res, 400, {
          error: 'unauthorized_client',
          error_description: `client_id desconocido: ${clientId}`,
        });
      }
      if (!redirectUri || !client.allowedRedirectUris.has(redirectUri)) {
        return sendJson(res, 400, {
          error: 'invalid_request',
          error_description: `redirect_uri no registrada exactamente (${redirectUri}). Permitidas en Mock: ${[
            ...client.allowedRedirectUris,
          ].join(', ')}`,
        });
      }
      if (!['code', 'token'].includes(responseType)) {
        return sendJson(res, 400, {
          error: 'unsupported_response_type',
          error_description: `response_type '${responseType}' no soportado (usa 'code' o 'token' en Implicit).`,
        });
      }

      return sendHtml(res, 200, renderConsentPage(q, client));
    }

    // 4. POST /mock/as/authorize/decision
    if (pathname === '/mock/as/authorize/decision' && req.method === 'POST') {
      const params = new URLSearchParams(rawBody);
      const clientId = params.get('client_id') || '';
      const redirectUri = params.get('redirect_uri') || '';
      const responseType = params.get('response_type') || 'code';
      const scope = params.get('scope') || envConfig.scopes;
      const state = params.get('state') || '';
      const codeChallenge = params.get('code_challenge') || '';
      const codeChallengeMethod = params.get('code_challenge_method') || '';
      const decision = params.get('decision') || 'deny';

      const client = allowedClients.get(clientId);
      if (!client || !client.allowedRedirectUris.has(redirectUri)) {
        return sendJson(res, 400, {
          error: 'invalid_request',
          error_description: 'Cliente o redirect_uri inválidos.',
        });
      }

      const target = new URL(redirectUri);

      if (decision !== 'approve') {
        if (responseType === 'token') {
          const frag = new URLSearchParams({ error: 'access_denied' });
          if (state) frag.set('state', state);
          target.hash = frag.toString();
        } else {
          target.searchParams.set('error', 'access_denied');
          if (state) target.searchParams.set('state', state);
        }
        res.writeHead(302, { Location: target.toString(), 'Cache-Control': 'no-store' });
        res.end();
        return;
      }

      if (responseType === 'token') {
        // Implicit (Deprecated): entrega el access_token en el fragmento # y SIN refresh_token
        const bundle = issueTokenBundle({
          sub: ephemeralDemoUsername,
          clientId,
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
        res.writeHead(302, {
          Location: target.toString(),
          'Cache-Control': 'no-store',
          'X-OAuth-Warning': 'Implicit flow is deprecated in OAuth 2.1 / RFC 9700',
        });
        res.end();
        return;
      }

      // Authorization Code (con o sin PKCE)
      const code = `ac_${randomToken(18)}`;
      authCodes.set(code, {
        code,
        clientId,
        redirectUri,
        scope,
        sub: ephemeralDemoUsername,
        codeChallenge: codeChallenge || null,
        codeChallengeMethod: codeChallengeMethod || (codeChallenge ? 'plain' : null),
        used: false,
        expiresAt: Date.now() + 180 * 1000,
      });

      target.searchParams.set('code', code);
      if (state) target.searchParams.set('state', state);
      res.writeHead(302, { Location: target.toString(), 'Cache-Control': 'no-store' });
      res.end();
      return;
    }

    // 5. POST /mock/as/device_authorization (RFC 8628)
    if (pathname === '/mock/as/device_authorization' && req.method === 'POST') {
      const params = new URLSearchParams(rawBody);
      const clientId = params.get('client_id') || '';
      const scope = params.get('scope') || envConfig.scopes;
      if (!allowedClients.has(clientId)) {
        return sendJson(res, 400, {
          error: 'invalid_client',
          error_description: 'client_id inválido para device_authorization.',
        });
      }

      const deviceCode = `dc_${randomToken(20)}`;
      const userCode = generateUserCode();
      const verificationUri = `http://localhost:${envConfig.port}/mock/as/device`;
      const interval = 5;

      deviceCodes.set(deviceCode, {
        deviceCode,
        userCode,
        clientId,
        scope,
        status: 'pending',
        interval,
        lastPollAt: 0,
        expiresAt: Date.now() + 300 * 1000,
      });

      return sendJson(res, 200, {
        device_code: deviceCode,
        user_code: userCode,
        verification_uri: verificationUri,
        verification_uri_complete: `${verificationUri}?user_code=${encodeURIComponent(userCode)}`,
        expires_in: 300,
        interval,
      });
    }

    // 6. GET / POST /mock/as/device (Interfaz de usuario para aprobar user_code)
    if (pathname === '/mock/as/device' && req.method === 'GET') {
      const prefill = parsedUrl.searchParams.get('user_code') || '';
      return sendHtml(res, 200, renderDevicePage(prefill));
    }

    if (pathname === '/mock/as/device' && req.method === 'POST') {
      const params = new URLSearchParams(rawBody);
      const submittedCode = (params.get('user_code') || '').trim().toUpperCase();
      const decision = params.get('decision') || 'deny';

      let match = null;
      for (const rec of deviceCodes.values()) {
        if (rec.userCode === submittedCode && rec.expiresAt > Date.now()) {
          match = rec;
          break;
        }
      }
      if (!match) {
        return sendHtml(
          res,
          404,
          renderDevicePage(submittedCode, 'Código de usuario inválido o expirado.', true)
        );
      }

      match.status = decision === 'approve' ? 'approved' : 'denied';
      const msg =
        match.status === 'approved'
          ? `Dispositivo autorizado (${submittedCode}). Ya puedes regresar a tu CLI/Postman y ejecutar el siguiente polling.`
          : `Autorización denegada (${submittedCode}). El dispositivo recibirá access_denied.`;
      return sendHtml(res, 200, renderDevicePage(submittedCode, msg, match.status !== 'approved'));
    }

    // 7. POST /mock/as/token
    if (pathname === '/mock/as/token' && req.method === 'POST') {
      const params = new URLSearchParams(rawBody);
      const grantType = params.get('grant_type') || '';
      const clientAuth = parseClientAuth(req, params);
      const client = allowedClients.get(clientAuth.clientId);

      // 7a. authorization_code
      if (grantType === 'authorization_code') {
        const code = params.get('code') || '';
        const redirectUri = params.get('redirect_uri') || '';
        const codeVerifier = params.get('code_verifier') || '';

        const record = authCodes.get(code);
        if (!record) {
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'authorization_code desconocido o inválido.',
          });
        }

        // Protección RFC 6749 §4.1.2: si se reusa un code ya consumido, revocar tokens previos
        if (record.used) {
          const prevJtis = issuedTokensByCode.get(code) || [];
          prevJtis.forEach((jti) => revokedJtis.add(jti));
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description:
              'Authorization code ya fue utilizado (replay detectado). Tokens previos emitidos con este code han sido revocados.',
          });
        }

        if (Date.now() > record.expiresAt) {
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'authorization_code expirado.',
          });
        }

        if (record.clientId !== clientAuth.clientId) {
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'client_id no coincide con el propietario del authorization_code.',
          });
        }

        if (record.redirectUri !== redirectUri) {
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'redirect_uri no coincide exactamente con la usada en /authorize.',
          });
        }

        // Validación PKCE
        if (record.codeChallenge) {
          if (!codeVerifier) {
            return sendJson(res, 400, {
              error: 'invalid_grant',
              error_description: 'Falta code_verifier requerido por PKCE.',
            });
          }
          const computed =
            record.codeChallengeMethod === 'S256'
              ? sha256Base64Url(codeVerifier)
              : codeVerifier;
          if (computed !== record.codeChallenge) {
            return sendJson(res, 400, {
              error: 'invalid_grant',
              error_description:
                'PKCE verification failed: SHA-256(code_verifier) no coincide con code_challenge.',
            });
          }
        } else if (clientAuth.clientSecret) {
          // Si no usó PKCE pero envió client_secret, validarlo para flujo confidencial
          if (clientAuth.clientSecret !== ephemeralConfidentialSecret) {
            return sendJson(res, 401, {
              error: 'invalid_client',
              error_description: 'client_secret inválido para cliente confidencial.',
            });
          }
        }

        record.used = true;
        const bundle = issueTokenBundle({
          sub: record.sub,
          clientId: record.clientId,
          scope: record.scope,
          grantType: record.codeChallenge ? 'authorization_code+pkce' : 'authorization_code',
          includeRefresh: true,
          sourceCode: code,
        });
        return sendJson(res, 200, bundle);
      }

      // 7b. refresh_token (con rotación y detección de reuso)
      if (grantType === 'refresh_token') {
        const rt = params.get('refresh_token') || '';
        const record = refreshTokens.get(rt);
        if (!record) {
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'refresh_token desconocido.',
          });
        }
        if (record.used || record.revoked) {
          revokeFamily(record.familyId);
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description:
              'Reuso de refresh_token detectado (rotación violada). Toda la familia de tokens ha sido revocada.',
          });
        }
        if (Date.now() > record.expiresAt) {
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'refresh_token expirado.',
          });
        }
        if (clientAuth.clientId && clientAuth.clientId !== record.clientId) {
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'client_id no coincide con el refresh_token.',
          });
        }

        record.used = true;
        const requestedScope = params.get('scope');
        let grantedScope = record.scope;
        if (requestedScope) {
          const originalSet = new Set(record.scope.split(/\s+/));
          const reqList = requestedScope.split(/\s+/).filter(Boolean);
          if (!reqList.every((s) => originalSet.has(s))) {
            return sendJson(res, 400, {
              error: 'invalid_scope',
              error_description: 'No puedes escalar scopes al refrescar un token.',
            });
          }
          grantedScope = reqList.join(' ');
        }

        const bundle = issueTokenBundle({
          sub: record.sub,
          clientId: record.clientId,
          scope: grantedScope,
          grantType: 'refresh_token',
          includeRefresh: true,
          familyId: record.familyId,
        });
        return sendJson(res, 200, bundle);
      }

      // 7c. client_credentials (M2M — SIN refresh_token según RFC 6749 §4.4.3)
      if (grantType === 'client_credentials') {
        if (!client || clientAuth.clientSecret !== ephemeralConfidentialSecret) {
          return sendJson(
            res,
            401,
            {
              error: 'invalid_client',
              error_description:
                'Autenticación de cliente fallida. En Mock Mode usa el client_id y el ephemeral_client_secret mostrado en el panel (por Basic Auth o body).',
            },
            { 'WWW-Authenticate': 'Basic realm="OAuth2-Mock-AS"' }
          );
        }
        const scope = params.get('scope') || envConfig.scopes;
        const bundle = issueTokenBundle({
          sub: `service:${client.client_id}`,
          clientId: client.client_id,
          scope,
          grantType: 'client_credentials',
          includeRefresh: false,
        });
        return sendJson(res, 200, bundle);
      }

      // 7d. device_code (RFC 8628)
      if (grantType === 'urn:ietf:params:oauth:grant-type:device_code') {
        const deviceCode = params.get('device_code') || '';
        const record = deviceCodes.get(deviceCode);
        if (!record) {
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description: 'device_code desconocido.',
          });
        }
        if (Date.now() > record.expiresAt) {
          return sendJson(res, 400, {
            error: 'expired_token',
            error_description: 'El device_code ha expirado. Inicia un nuevo flujo.',
          });
        }

        const now = Date.now();
        if (record.status === 'pending') {
          if (record.lastPollAt && now - record.lastPollAt < Math.max(2500, (record.interval - 2) * 1000)) {
            record.interval += 5;
            record.lastPollAt = now;
            return sendJson(res, 400, {
              error: 'slow_down',
              error_description: `Polling demasiado rápido. Espera al menos ${record.interval}s antes de reintentar.`,
              interval: record.interval,
            });
          }
          record.lastPollAt = now;
          return sendJson(res, 400, {
            error: 'authorization_pending',
            error_description: 'El usuario aún no autoriza el dispositivo en verification_uri.',
          });
        }

        if (record.status === 'denied') {
          deviceCodes.delete(deviceCode);
          return sendJson(res, 400, {
            error: 'access_denied',
            error_description: 'El usuario denegó la solicitud del dispositivo.',
          });
        }

        if (record.status === 'approved') {
          deviceCodes.delete(deviceCode);
          const bundle = issueTokenBundle({
            sub: ephemeralDemoUsername,
            clientId: record.clientId,
            scope: record.scope,
            grantType: 'urn:ietf:params:oauth:grant-type:device_code',
            includeRefresh: true,
          });
          return sendJson(res, 200, bundle);
        }
      }

      // 7e. password (ROPC — Deprecated)
      if (grantType === 'password') {
        const username = params.get('username') || '';
        const password = params.get('password') || '';
        if (!client) {
          return sendJson(res, 401, {
            error: 'invalid_client',
            error_description: 'client_id inválido.',
          });
        }
        if (username !== ephemeralDemoUsername || password !== ephemeralDemoPassword) {
          return sendJson(res, 400, {
            error: 'invalid_grant',
            error_description:
              'Credenciales de usuario inválidas. En Mock Mode usa el usuario/contraseña efímeros mostrados en el panel.',
          });
        }
        const scope = params.get('scope') || envConfig.scopes;
        const bundle = issueTokenBundle({
          sub: username,
          clientId: client.client_id,
          scope,
          grantType: 'password',
          includeRefresh: true,
        });
        return sendJson(res, 200, bundle, {
          Deprecation: 'true',
          'X-OAuth-Warning': 'Resource Owner Password Credentials is removed in OAuth 2.1',
        });
      }

      return sendJson(res, 400, {
        error: 'unsupported_grant_type',
        error_description: `grant_type '${grantType}' no soportado.`,
      });
    }

    // 8. Resource Server protegido: /mock/rs/api/profile y /mock/rs/api/products
    if (pathname === '/mock/rs/api/profile' || pathname === '/mock/rs/api/products') {
      const auth = req.headers.authorization || '';
      if (!auth.startsWith('Bearer ')) {
        return sendJson(
          res,
          401,
          {
            error: 'invalid_token',
            error_description: 'Falta header Authorization: Bearer <access_token>.',
          },
          { 'WWW-Authenticate': 'Bearer realm="OAuth2-Lab-RS"' }
        );
      }

      const token = auth.slice(7).trim();
      const verified = verifyJwt(token);
      if (!verified.valid) {
        return sendJson(
          res,
          401,
          {
            error: verified.error,
            error_description: verified.description,
          },
          {
            'WWW-Authenticate': `Bearer realm="OAuth2-Lab-RS", error="${verified.error}", error_description="${verified.description}"`,
          }
        );
      }

      const scopes = String(verified.payload.scope || '').split(/\s+/).filter(Boolean);
      const requiredScope = pathname.endsWith('/profile') ? 'profile:read' : 'products:read';

      if (!scopes.includes(requiredScope)) {
        return sendJson(
          res,
          403,
          {
            error: 'insufficient_scope',
            error_description: `El token es válido pero no contiene el scope requerido '${requiredScope}'.`,
            required_scope: requiredScope,
            token_scopes: scopes,
          },
          {
            'WWW-Authenticate': `Bearer realm="OAuth2-Lab-RS", error="insufficient_scope", scope="${requiredScope}"`,
          }
        );
      }

      if (pathname.endsWith('/profile')) {
        return sendJson(res, 200, {
          source: 'mock-resource-server',
          subject: verified.payload.sub,
          client_id: verified.payload.client_id,
          group: 'Grupo 5',
          grant_type: verified.payload.grant_type,
          scopes,
          profile: {
            full_name: 'Estudiante Seguridad OAuth2',
            role: 'Security Engineer Apprentice',
            email: 'grupo5@lab.local',
          },
        });
      }

      return sendJson(res, 200, {
        source: 'mock-resource-server',
        client_id: verified.payload.client_id,
        scopes,
        products: [
          { id: 'PRD-101', name: 'Hardware Security Key FIDO2', price_usd: 55, stock: 18 },
          { id: 'PRD-102', name: 'API Gateway Audit Suite', price_usd: 199, stock: 7 },
          { id: 'PRD-103', name: 'Zero-Trust Workshop License', price_usd: 0, stock: 99 },
        ],
      });
    }

    return sendJson(res, 404, { error: 'not_found', path: pathname });
  }

  return {
    handle,
    getMockMeta: () => ({
      ephemeralClientSecret: ephemeralConfidentialSecret,
      ephemeralDemoUsername,
      ephemeralDemoPassword,
    }),
  };
}

module.exports = { createMockOAuthServer, base64UrlEncode, sha256Base64Url };
