(function (global) {
  'use strict';

  const C = global.OAuthHubCrypto;

  function esc(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  async function copyWithFeedback(btn, text) {
    try {
      await navigator.clipboard.writeText(text);
      const prev = btn.textContent;
      btn.textContent = '¡Copiado!';
      setTimeout(() => (btn.textContent = prev), 1200);
    } catch {
      alert('No se pudo copiar automáticamente; selecciona el texto manualmente.');
    }
  }

  function decodeJwtWithAudit(token) {
    const raw = String(token || '').trim();
    if (!raw) return { ok: false, error: 'Pega un JWT para decodificarlo y auditarlo.' };
    const parts = raw.split('.');
    if (parts.length !== 3) {
      return {
        ok: false,
        opaque: true,
        error: 'No tiene 3 partes (header.payload.signature). Puede ser un token opaco (requiere introspección en el AS).',
      };
    }
    try {
      const header = JSON.parse(C.decodeBase64UrlToString(parts[0]));
      const payload = JSON.parse(C.decodeBase64UrlToString(parts[1]));
      const now = Math.floor(Date.now() / 1000);
      const findings = [];

      if (String(header.alg || '').toLowerCase() === 'none') {
        findings.push({ level: 'danger', msg: 'CRÍTICO: alg="none" (token sin firma criptográfica).' });
      } else if (header.alg === 'HS256') {
        findings.push({ level: 'info', msg: 'Firma simétrica HS256: AS y RS comparten secreto (en producción multi-servicio suele preferirse RS256/ES256 + JWKS).' });
      } else if (['RS256', 'ES256', 'PS256'].includes(header.alg)) {
        findings.push({ level: 'success', msg: `Firma asimétrica ${header.alg}: el RS valida con llave pública (JWKS) sin conocer la llave privada.` });
      }

      let remaining = null;
      if (typeof payload.exp !== 'number') {
        findings.push({ level: 'warn', msg: 'Sin claim "exp": un token sin expiración aumenta gravemente el impacto ante robo.' });
      } else {
        remaining = payload.exp - now;
        if (remaining <= 0) {
          findings.push({ level: 'danger', msg: `Token EXPIRADO hace ${Math.abs(remaining)}s (el RS debe responder 401 Unauthorized).` });
        } else {
          findings.push({ level: 'success', msg: `Token vigente: expira en ${remaining}s (${new Date(payload.exp * 1000).toLocaleString()}).` });
        }
      }

      if (!payload.scope && !payload.scp) {
        findings.push({ level: 'warn', msg: 'No se detecta claim "scope" / "scp" para control granular de permisos.' });
      } else {
        findings.push({ level: 'info', msg: `Scopes presentes: ${payload.scope || payload.scp}` });
      }

      return {
        ok: true,
        header,
        payload,
        signature: `${parts[2].slice(0, 24)}... (${parts[2].length} chars Base64URL)`,
        remaining,
        iatHuman: typeof payload.iat === 'number' ? new Date(payload.iat * 1000).toLocaleString() : '—',
        expHuman: typeof payload.exp === 'number' ? new Date(payload.exp * 1000).toLocaleString() : '—',
        findings,
      };
    } catch (err) {
      return { ok: false, error: `Error al decodificar JWT: ${err.message}` };
    }
  }

  function auditOAuthUrl(rawUrl) {
    const str = String(rawUrl || '').trim();
    if (!str) return null;
    let parsed;
    try {
      parsed = new URL(str);
    } catch {
      return { error: 'URL inválida. Asegúrate de incluir http:// o https://.' };
    }

    const query = Object.fromEntries(parsed.searchParams.entries());
    const hashRaw = parsed.hash.startsWith('#') ? parsed.hash.slice(1) : '';
    const fragment = hashRaw ? Object.fromEntries(new URLSearchParams(hashRaw).entries()) : {};
    const alerts = [];

    if (query.response_type === 'token' || fragment.access_token) {
      alerts.push({ level: 'danger', text: 'Antipatrón Implicit detectado: access_token o response_type=token en URL/fragmento (#). Eliminado en OAuth 2.1.' });
    }
    if (query.code_verifier || fragment.code_verifier) {
      alerts.push({ level: 'danger', text: 'FUGA CRÍTICA PKCE: code_verifier apareció en la URL. Jamás debe viajar en query ni fragmento; solo en POST /token body.' });
    }
    if (query.client_secret || fragment.client_secret) {
      alerts.push({ level: 'danger', text: 'FUGA CRÍTICA: client_secret expuesto en la URL.' });
    }
    if (query.access_token) {
      alerts.push({ level: 'danger', text: 'FUGA CRÍTICA: access_token en query string (?access_token=...) queda grabado en logs y Referer.' });
    }
    if (query.code_challenge_method === 'plain') {
      alerts.push({ level: 'warn', text: 'PKCE con método "plain" es inseguro: RFC 7636 / OAuth 2.1 exige code_challenge_method=S256.' });
    }
    if ((query.response_type || query.code) && !query.state && !fragment.state) {
      alerts.push({ level: 'warn', text: 'Falta parámetro "state": riesgo de CSRF / Login Fixation.' });
    }
    if (query.response_type === 'code' && query.code_challenge && query.code_challenge_method === 'S256' && query.state) {
      alerts.push({ level: 'success', text: 'Solicitud conforme a OAuth 2.1: response_type=code + PKCE S256 + state anti-CSRF.' });
    }
    if (query.code && !fragment.access_token) {
      alerts.push({ level: 'info', text: 'Callback válido con authorization_code. Recuerda: single-use y canjear en POST /token.' });
    }

    return {
      originPath: `${parsed.origin}${parsed.pathname}`,
      query,
      fragment,
      alerts,
    };
  }

  function buildSnippets(cfg) {
    const authBase = (cfg.authServer || 'http://172.29.81.80:8000').replace(/\/+$/, '');
    const rsBase = (cfg.resourceServer || 'http://172.29.81.80:8001').replace(/\/+$/, '');
    const cid = cfg.clientId || 'cli_1e8abd8695bcaafb';
    const csec = cfg.clientSecret || '<CLIENT_SECRET>';
    const redir = cfg.redirectUri || 'https://www.tryhackme.com';
    const scopes = cfg.scopes || 'profile:read products:read';
    const code = cfg.authCode || '<AUTH_CODE>';
    const verifier = cfg.codeVerifier || '<CODE_VERIFIER>';
    const challenge = cfg.codeChallenge || '<CODE_CHALLENGE_S256>';
    const state = cfg.state || '<STATE>';
    const token = cfg.accessToken || '<ACCESS_TOKEN>';
    const refresh = cfg.refreshToken || '<REFRESH_TOKEN>';
    const deviceCode = cfg.deviceCode || '<DEVICE_CODE>';

    const authUrl = `${authBase}/authorize?response_type=code&client_id=${encodeURIComponent(cid)}&redirect_uri=${encodeURIComponent(redir)}&scope=${encodeURIComponent(scopes)}&state=${encodeURIComponent(state)}&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256`;

    const curlCode = `# === 1. URL /authorize (abrir en Chrome con DevTools > Network > Preserve log) ===
${authUrl}

# === 2. Intercambiar authorization_code + PKCE S256 ===
curl -i -X POST "${authBase}/token" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  --data-urlencode "grant_type=authorization_code" \\
  --data-urlencode "client_id=${cid}" \\
  --data-urlencode "code=${code}" \\
  --data-urlencode "redirect_uri=${redir}" \\
  --data-urlencode "code_verifier=${verifier}"

# === 3. Consumir Resource Server (/api/profile y /api/products) ===
curl -i "${rsBase}/api/profile" -H "Authorization: Bearer ${token}"
curl -i "${rsBase}/api/products" -H "Authorization: Bearer ${token}"

# === 4. Renovar con refresh_token (tras 401 Unauthorized) ===
curl -i -X POST "${authBase}/token" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  --data-urlencode "grant_type=refresh_token" \\
  --data-urlencode "client_id=${cid}" \\
  --data-urlencode "refresh_token=${refresh}"

# === 5. Client Credentials (M2M con Authorization: Basic) ===
curl -i -X POST "${authBase}/token" \\
  -u "${cid}:${csec}" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  --data-urlencode "grant_type=client_credentials" \\
  --data-urlencode "scope=${scopes}"

# === 6. Device Code (Inicio + Polling RFC 8628) ===
curl -i -X POST "${authBase}/device_authorization" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  --data-urlencode "client_id=${cid}" \\
  --data-urlencode "scope=${scopes}"

curl -i -X POST "${authBase}/token" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:device_code" \\
  --data-urlencode "device_code=${deviceCode}" \\
  --data-urlencode "client_id=${cid}"`;

    const pythonCode = `import base64, hashlib, secrets, urllib.parse, requests

AUTH_SERVER = "${authBase}"
RESOURCE_SERVER = "${rsBase}"
CLIENT_ID = "${cid}"
REDIRECT_URI = "${redir}"
SCOPES = "${scopes}"

# 1. Generar PKCE S256 (sin relleno '=') y state anti-CSRF
code_verifier = secrets.token_urlsafe(32)
digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
state = secrets.token_urlsafe(16)

params = urllib.parse.urlencode({
    "response_type": "code",
    "client_id": CLIENT_ID,
    "redirect_uri": REDIRECT_URI,
    "scope": SCOPES,
    "state": state,
    "code_challenge": code_challenge,
    "code_challenge_method": "S256",
})
print("Abre en navegador:", f"{AUTH_SERVER}/authorize?{params}")
print("code_verifier:", code_verifier)

# 2. Intercambiar authorization_code en POST /token
auth_code = input("Pega el ?code= recibido: ").strip()
tok_res = requests.post(f"{AUTH_SERVER}/token", data={
    "grant_type": "authorization_code",
    "client_id": CLIENT_ID,
    "code": auth_code,
    "redirect_uri": REDIRECT_URI,
    "code_verifier": code_verifier,
})
print("POST /token ->", tok_res.status_code, tok_res.headers.get("Cache-Control"))
tokens = tok_res.json()
print(tokens)

# 3. Consumir /api/profile y /api/products
headers = {"Authorization": f"Bearer {tokens['access_token']}"}
print("PROFILE:", requests.get(f"{RESOURCE_SERVER}/api/profile", headers=headers).json())
print("PRODUCTS:", requests.get(f"{RESOURCE_SERVER}/api/products", headers=headers).json())`;

    const powershellCode = `# 1. Generar PKCE S256 en PowerShell (sin librerías externas)
$bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$verifier = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_')
$hash = [System.Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($verifier))
$challenge = [Convert]::ToBase64String($hash).TrimEnd('=').Replace('+','-').Replace('/','_')
Write-Host "code_verifier : $verifier"
Write-Host "code_challenge: $challenge"

# 2. Intercambiar code en POST /token
$tokenResp = Invoke-RestMethod -Method Post -Uri "${authBase}/token" -ContentType "application/x-www-form-urlencoded" -Body @{
  grant_type    = "authorization_code"
  client_id     = "${cid}"
  code          = "${code}"
  redirect_uri  = "${redir}"
  code_verifier = $verifier
}
$tokenResp | ConvertTo-Json

# 3. Llamar /api/profile con Bearer
Invoke-RestMethod -Uri "${rsBase}/api/profile" -Headers @{ Authorization = "Bearer $($tokenResp.access_token)" }`;

    const postmanCode = `// === PRE-REQUEST SCRIPT (GET /authorize — genera PKCE S256 + state) ===
const toB64Url = (wa) => wa.toString(CryptoJS.enc.Base64).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
const verifier = toB64Url(CryptoJS.lib.WordArray.random(32));
const challenge = toB64Url(CryptoJS.SHA256(verifier));
const state = toB64Url(CryptoJS.lib.WordArray.random(16));
pm.environment.set('code_verifier', verifier);
pm.environment.set('code_challenge', challenge);
pm.environment.set('state', state);

// === POST-RESPONSE SCRIPT (POST /token — guarda tokens y valida Cache-Control) ===
pm.test('200 OK', () => pm.response.to.have.status(200));
pm.test('Cache-Control: no-store', () => pm.expect((pm.response.headers.get('Cache-Control')||'').toLowerCase()).to.include('no-store'));
const d = pm.response.json();
if (d.access_token) pm.environment.set('access_token', d.access_token);
if (d.refresh_token) pm.environment.set('refresh_token', d.refresh_token);

// === POST-RESPONSE SCRIPT (/api/profile — auto-refresh ante 401) ===
if (pm.response.code === 401 && pm.environment.get('refresh_token')) {
  pm.sendRequest({
    url: pm.environment.get('auth_server') + '/token',
    method: 'POST',
    header: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: { mode: 'urlencoded', urlencoded: [
      { key: 'grant_type', value: 'refresh_token' },
      { key: 'client_id', value: pm.environment.get('client_id') },
      { key: 'refresh_token', value: pm.environment.get('refresh_token') }
    ]}
  }, (err, res) => {
    if (!err && res.code === 200) {
      const r = res.json();
      pm.environment.set('access_token', r.access_token);
      if (r.refresh_token) pm.environment.set('refresh_token', r.refresh_token);
    }
  });
}`;

    return { curlCode, pythonCode, powershellCode, postmanCode };
  }

  const REFERENCES = {
    params: [
      { name: 'response_type', where: 'GET /authorize (Query)', flows: 'Auth Code / PKCE / Implicit', detail: 'code (estándar vigente) o token (Implicit — DEPRECADO).' },
      { name: 'grant_type', where: 'POST /token (Body)', flows: 'Todos con /token', detail: 'authorization_code | refresh_token | client_credentials | urn:ietf:params:oauth:grant-type:device_code | password (ROPC deprecado).' },
      { name: 'client_id', where: 'Query / Body / Basic', flows: 'Todos', detail: 'Identificador público del cliente (ej. cli_1e8abd8695bcaafb).' },
      { name: 'client_secret', where: 'Header Basic / POST Body', flows: 'Solo Confidenciales (Auth Code / M2M)', detail: 'Secreto del backend. NUNCA en clientes públicos (SPA/Móvil) ni en URLs.' },
      { name: 'redirect_uri', where: 'Query (/authorize) + Body (/token)', flows: 'Auth Code / PKCE / Implicit', detail: 'Validación EXACTA carácter por carácter para evitar Open Redirect.' },
      { name: 'scope', where: 'Query / Body', flows: 'Todos', detail: 'Permisos separados por espacio (ej. profile:read products:read). Principio de mínimo privilegio.' },
      { name: 'state', where: 'Query ida y vuelta', flows: 'Flujos con navegador', detail: 'Token aleatorio ligado a la sesión contra CSRF / Login Fixation.' },
      { name: 'code_challenge + code_challenge_method', where: 'GET /authorize (Query)', flows: 'PKCE (OAuth 2.1 obligatorio)', detail: 'BASE64URL(SHA-256(code_verifier)) sin "=" y método S256.' },
      { name: 'code_verifier', where: 'POST /token (Body)', flows: 'PKCE', detail: '43–128 chars de alta entropía. NUNCA viaja en URL.' },
      { name: 'device_code / user_code', where: '/device_authorization + Polling', flows: 'Device Code (RFC 8628)', detail: 'user_code se muestra en pantalla; device_code se guarda privado para polling.' },
    ],
    httpCodes: [
      { code: '200 OK', context: 'POST /token · GET /api/*', meaning: 'Token emitido (exigir Cache-Control: no-store) o recurso entregado.' },
      { code: '302 Found', context: 'Tras consentimiento /authorize', meaning: 'Redirección con header Location hacia redirect_uri (?code=&state= en Code/PKCE; #access_token= en Implicit deprecado).' },
      { code: '400 invalid_request', context: 'AS (/authorize, /token)', meaning: 'Falta parámetro obligatorio, parámetro duplicado o redirect_uri no registrada.' },
      { code: '400 invalid_grant', context: 'POST /token', meaning: 'authorization_code expirado/ya usado (replay), PKCE code_verifier no coincide, redirect_uri distinta o refresh_token revocado.' },
      { code: '400 unauthorized_client', context: 'AS', meaning: 'El client_id no existe o no tiene permiso para usar ese grant_type/response_type.' },
      { code: '400 unsupported_grant_type', context: 'POST /token', meaning: 'grant_type no soportado (ej. password en un servidor OAuth 2.1).' },
      { code: '400 authorization_pending', context: 'Device Code Polling', meaning: 'Normal: el usuario aún no aprueba el user_code; seguir esperando interval segundos.' },
      { code: '400 slow_down', context: 'Device Code Polling', meaning: 'Polling demasiado rápido: el cliente DEBE incrementar interval en +5 segundos (RFC 8628 §3.5).' },
      { code: '400 access_denied / expired_token', context: 'Callback / Device Code', meaning: 'El usuario rechazó el consentimiento o el device_code caducó.' },
      { code: '401 Unauthorized', context: 'RS (/api/*) o AS (invalid_client)', meaning: 'Token ausente, firma inválida, token expirado/revocado (WWW-Authenticate: Bearer error="invalid_token") o client_secret incorrecto.' },
      { code: '403 Forbidden', context: 'RS (/api/*)', meaning: 'Token válido pero sin el scope requerido (error="insufficient_scope", ej. falta products:read).' },
    ],
    decisionMatrix: [
      { scenario: 'SPA (React/Angular/Vue), App Móvil o CLI con usuario humano', flow: 'Authorization Code + PKCE (S256)', why: 'Cliente público sin client_secret; PKCE protege el intercambio del code.' },
      { scenario: 'App Web tradicional con Backend seguro + usuario humano', flow: 'Authorization Code + PKCE (OAuth 2.1)', why: 'Combina client_secret en back-channel + PKCE contra code injection.' },
      { scenario: 'Microservicio → Microservicio, cron job, worker sin usuario', flow: 'Client Credentials', why: 'M2M puro; usa Basic/mTLS y no emite refresh_token.' },
      { scenario: 'Smart TV, consola de videojuegos, impresora, CLI sin navegador', flow: 'Device Code (RFC 8628)', why: 'Aprueba en un segundo dispositivo con navegador/MFA y hace polling.' },
      { scenario: 'Pregunta trampa: SPA pidiendo response_type=token en #fragment', flow: 'INCORRECTO (Implicit deprecado)', why: 'Expone el token en URL/historial/XSS y no emite refresh_token. Migrar a PKCE.' },
      { scenario: 'Pregunta trampa: App móvil pidiendo usuario/clave con grant_type=password', flow: 'INCORRECTO (ROPC eliminado en 2.1)', why: 'Expone contraseñas al cliente y rompe MFA/Passkeys/SSO. Migrar a PKCE.' },
    ],
    attacks: [
      { attack: 'CSRF / Login Fixation en callback', defense: 'Parámetro state aleatorio por sesión + verificación estricta (o PKCE).' },
      { attack: 'Interceptación de authorization_code (app móvil / logs)', defense: 'PKCE con S256 (SHA-256 + Base64URL sin "=").' },
      { attack: 'Robo de code/token vía Open Redirect', defense: 'Comparación exacta de redirect_uri (sin wildcards) en /authorize y /token.' },
      { attack: 'Replay de authorization_code', defense: 'Códigos de un solo uso y corta vida; si se reusa, revocar tokens ya emitidos (RFC 6749 §4.1.2).' },
      { attack: 'Robo y reuso de refresh_token', defense: 'Rotación de refresh_token + detección de reuso (revocar toda la familia).' },
      { attack: 'Fuga de tokens en caché HTTP / proxies', defense: 'Cache-Control: no-store y Pragma: no-cache en /token; enviar token solo en Authorization: Bearer.' },
      { attack: 'Escalación de privilegios en Resource Server', defense: 'Validar aud, iss, exp, firma y scopes por endpoint (403 insufficient_scope).' },
    ],
  };

  function renderExamTools(container, sharedContext) {
    container.innerHTML = `
      <div class="tools-subnav">
        <button class="tool-tab active" data-tab="pkce" type="button">Generador PKCE</button>
        <button class="tool-tab" data-tab="jwt" type="button">Decodificador JWT</button>
        <button class="tool-tab" data-tab="crypto" type="button">SHA-256 / Base64 / Basic</button>
        <button class="tool-tab" data-tab="url" type="button">Auditor de URL OAuth</button>
        <button class="tool-tab" data-tab="snippets" type="button">curl / Python / Postman</button>
        <button class="tool-tab" data-tab="hints" type="button">💡 Pistas y Playbook</button>
        <button class="tool-tab" data-tab="refs" type="button">Referencias Rápidas</button>
      </div>

      <!-- TAB 1: PKCE -->
      <div class="tool-pane active" id="pane-pkce">
        <div class="grid-2">
          <div class="subcard">
            <h3>Generador PKCE (RFC 7636 — S256)</h3>
            <p class="muted small">Calcula <code>code_verifier</code> criptográficamente aleatorio y su <code>code_challenge = BASE64URL(SHA-256(verifier))</code> sin relleno <code>=</code>, 100% en tu navegador.</p>
            <div class="btn-row" style="margin-bottom:.75rem;">
              <label style="display:flex;align-items:center;gap:.45rem;font-size:.85rem;">
                <span>Bytes aleatorios:</span>
                <select id="t-pkce-bytes" class="select-input" style="width:auto;">
                  <option value="32" selected>32 bytes (43 chars — mínimo RFC)</option>
                  <option value="48">48 bytes (64 chars)</option>
                  <option value="64">64 bytes (86 chars)</option>
                  <option value="96">96 bytes (128 chars — máximo RFC)</option>
                </select>
              </label>
              <button id="t-pkce-gen" class="btn btn-primary btn-sm" type="button">Generar nuevo par PKCE + state</button>
            </div>
            <div class="practice-stack" style="margin-top:.5rem;">
              <label>
                <span class="small muted">code_verifier (secreto — solo en POST /token)</span>
                <div class="input-with-btn">
                  <input id="t-pkce-verifier" class="mono-input" type="text" />
                  <button id="t-copy-verifier" class="btn btn-secondary btn-sm" type="button">Copiar</button>
                </div>
              </label>
              <label>
                <span class="small muted">code_challenge (S256 — para GET /authorize)</span>
                <div class="input-with-btn">
                  <input id="t-pkce-challenge" class="mono-input" type="text" readonly />
                  <button id="t-copy-challenge" class="btn btn-secondary btn-sm" type="button">Copiar</button>
                </div>
              </label>
              <label>
                <span class="small muted">state aleatorio anti-CSRF</span>
                <div class="input-with-btn">
                  <input id="t-pkce-state" class="mono-input" type="text" />
                  <button id="t-copy-state" class="btn btn-secondary btn-sm" type="button">Copiar</button>
                </div>
              </label>
            </div>
            <div id="t-pkce-stats" class="kv-mini" style="margin-top:.75rem;"></div>
          </div>

          <div class="subcard">
            <h3>Verificador de coincidencia PKCE (Examen)</h3>
            <p class="muted small">¿Te dieron un <code>code_verifier</code> y un <code>code_challenge</code> en el examen y necesitas verificar si corresponden en <code>S256</code>?</p>
            <div class="practice-stack" style="margin-top:.5rem;">
              <label>
                <span class="small muted">Pega code_verifier a comprobar</span>
                <input id="t-verify-v" class="mono-input" type="text" placeholder="code_verifier..." />
              </label>
              <label>
                <span class="small muted">Pega code_challenge esperado (Base64URL sin '=')</span>
                <input id="t-verify-c" class="mono-input" type="text" placeholder="code_challenge..." />
              </label>
              <div class="btn-row">
                <button id="t-verify-btn" class="btn btn-primary btn-sm" type="button">Verificar SHA-256(verifier) == challenge</button>
                <button id="t-verify-load" class="btn btn-ghost btn-sm" type="button">Cargar par generado</button>
              </div>
              <div id="t-verify-result" class="alert alert-info" style="margin-top:0;">Ingresa ambos valores para verificar.</div>
            </div>
          </div>
        </div>
      </div>

      <!-- TAB 2: JWT -->
      <div class="tool-pane" id="pane-jwt">
        <div class="subcard">
          <h3>Decodificador y Auditor JWT 100% Local</h3>
          <p class="muted small">Nunca envía tu token a servidores de terceros. Decodifica <code>header</code>, <code>payload</code>, fechas legibles (<code>iat</code>/<code>exp</code>) y ejecuta auditoría de seguridad automática.</p>
          <textarea id="t-jwt-in" rows="4" placeholder="Pega aquí cualquier access_token o id_token JWT (eyJ...)"></textarea>
          <div class="btn-row" style="margin-top:.6rem;">
            <button id="t-jwt-decode" class="btn btn-primary btn-sm" type="button">Decodificar y Auditar</button>
            <button id="t-jwt-sample" class="btn btn-secondary btn-sm" type="button">Cargar JWT de ejemplo</button>
            <button id="t-jwt-clear" class="btn btn-ghost btn-sm" type="button">Limpiar</button>
          </div>
          <div id="t-jwt-findings" class="practice-stack" style="margin-top:.85rem;"></div>
          <div class="grid-2" style="margin-top:.85rem;">
            <div>
              <h4 class="mini-title">Header</h4>
              <pre id="t-jwt-header" class="code-box small-code">—</pre>
              <h4 class="mini-title" style="margin-top:.75rem;">Timestamps y Firma</h4>
              <pre id="t-jwt-meta" class="code-box small-code">—</pre>
            </div>
            <div>
              <h4 class="mini-title">Payload (Claims)</h4>
              <pre id="t-jwt-payload" class="code-box small-code">—</pre>
            </div>
          </div>
        </div>
      </div>

      <!-- TAB 3: SHA-256 / Base64 / Basic Auth -->
      <div class="tool-pane" id="pane-crypto">
        <div class="grid-2">
          <div class="subcard">
            <h3>Calculadora SHA-256 + Base64 / Base64URL + URL Encode</h3>
            <p class="muted small">Escribe cualquier cadena (por ejemplo un <code>code_verifier</code> o <code>redirect_uri</code>) y obtén al instante todos los formatos evaluados en OAuth 2.0.</p>
            <textarea id="t-hash-in" rows="3" placeholder="Escribe texto para calcular SHA-256, Base64URL, URL encode..."></textarea>
            <div class="btn-row" style="margin:.6rem 0;">
              <button id="t-b64-decode-btn" class="btn btn-secondary btn-sm" type="button">Decodificar texto como Base64 / Base64URL</button>
              <button id="t-url-decode-btn" class="btn btn-secondary btn-sm" type="button">URL Decode</button>
            </div>
            <div id="t-hash-out" class="kv-mini">Escribe texto arriba para calcular en tiempo real...</div>
          </div>

          <div class="subcard">
            <h3>Generador y Decodificador <code>Authorization: Basic</code></h3>
            <p class="muted small">RFC 6749 §2.3.1: <code>Basic base64(client_id:client_secret)</code> para Client Credentials y Authorization Code confidencial.</p>
            <div class="practice-stack" style="margin-top:.5rem;">
              <label>
                <span class="small muted">client_id</span>
                <input id="t-basic-id" class="mono-input" type="text" value="cli_1e8abd8695bcaafb" />
              </label>
              <label>
                <span class="small muted">client_secret</span>
                <input id="t-basic-sec" class="mono-input" type="text" placeholder="mi_secreto_de_prueba" />
              </label>
              <div class="input-with-btn">
                <input id="t-basic-header" class="mono-input" type="text" readonly />
                <button id="t-copy-basic" class="btn btn-secondary btn-sm" type="button">Copiar</button>
              </div>
              <hr style="border:none;border-top:1px solid #334155;width:100%;" />
              <label>
                <span class="small muted">Decodificar header Basic recibido en el examen</span>
                <input id="t-basic-dec-in" class="mono-input" type="text" placeholder="Basic Y2xpXzFlOGFiZDg2OTViY2FhZmI6c2VjcmV0" />
              </label>
              <div id="t-basic-dec-out" class="kv-mini">Pega un valor Basic para decodificarlo...</div>
            </div>
          </div>
        </div>
      </div>

      <!-- TAB 4: URL Auditor -->
      <div class="tool-pane" id="pane-url">
        <div class="subcard">
          <h3>Inspector y Auditor de URLs OAuth 2.0</h3>
          <p class="muted small">Pega cualquier URL de <code>/authorize</code> o de redirección/callback (<code>?code=...&state=...</code> o <code>#access_token=...</code>) para desglosar parámetros y detectar fallos de seguridad al instante.</p>
          <textarea id="t-url-in" rows="3" placeholder="Pega una URL completa: http://172.29.81.80:8000/authorize?response_type=code&..."></textarea>
          <div class="btn-row" style="margin-top:.6rem;">
            <button id="t-url-analyze" class="btn btn-primary btn-sm" type="button">Analizar y Auditar URL</button>
            <button id="t-url-sample-good" class="btn btn-secondary btn-sm" type="button">Ejemplo PKCE válido</button>
            <button id="t-url-sample-bad" class="btn btn-danger btn-sm" type="button">Ejemplo con fallos de seguridad</button>
          </div>
          <div id="t-url-alerts" class="practice-stack" style="margin-top:.85rem;"></div>
          <div class="grid-2" style="margin-top:.85rem;">
            <div>
              <h4 class="mini-title">Query String Parameters (<code>?</code>)</h4>
              <pre id="t-url-query" class="code-box small-code">—</pre>
            </div>
            <div>
              <h4 class="mini-title">Fragment Parameters (<code>#</code>)</h4>
              <pre id="t-url-frag" class="code-box small-code">—</pre>
            </div>
          </div>
        </div>
      </div>

      <!-- TAB 5: Snippets curl / Python / PowerShell / Postman -->
      <div class="tool-pane" id="pane-snippets">
        <div class="subcard">
          <div class="section-head">
            <h3>Generador Multi-Herramienta (<code>curl</code> / Python / PowerShell / Postman)</h3>
            <div class="btn-row">
              <a class="btn btn-secondary btn-sm" href="./postman/OAuth2-Security-Lab.postman_collection.json" download>⬇ Colección Postman (.json)</a>
              <a class="btn btn-secondary btn-sm" href="./postman/OAuth2-Lab.postman_environment.json" download>⬇ Environment Postman (.json)</a>
            </div>
          </div>
          <div class="form-grid" style="margin-bottom:.9rem;">
            <label><span>Auth Server</span><input id="s-as" type="text" value="http://172.29.81.80:8000" /></label>
            <label><span>Resource Server</span><input id="s-rs" type="text" value="http://172.29.81.80:8001" /></label>
            <label><span>client_id</span><input id="s-cid" type="text" value="cli_1e8abd8695bcaafb" /></label>
            <label><span>redirect_uri</span><input id="s-redir" type="text" value="https://www.tryhackme.com" /></label>
            <label><span>scopes</span><input id="s-scopes" type="text" value="profile:read products:read" /></label>
            <label><span>auth_code (opcional)</span><input id="s-code" class="mono-input" type="text" placeholder="pega ?code=..." /></label>
          </div>
          <div class="tools-subnav" style="margin-bottom:.75rem;">
            <button class="snip-tab active" data-snip="curlCode" type="button">curl (Bash)</button>
            <button class="snip-tab" data-snip="pythonCode" type="button">Python 3 (requests)</button>
            <button class="snip-tab" data-snip="powershellCode" type="button">PowerShell</button>
            <button class="snip-tab" data-snip="postmanCode" type="button">Postman Scripts</button>
            <button id="s-copy-btn" class="btn btn-primary btn-sm" style="margin-left:auto;" type="button">Copiar código</button>
          </div>
          <pre id="s-code-out" class="code-box" style="max-height:420px;overflow-y:auto;"></pre>
        </div>
      </div>

      <!-- TAB 5.5: PISTAS Y PLAYBOOK DE EXAMEN -->
      <div class="tool-pane" id="pane-hints">
        <div class="subcard" style="margin-bottom:1rem;">
          <h3>1. Receta Rápida Paso a Paso (Si te quedas en blanco durante el examen)</h3>
          <div class="experiments-grid">
            <div class="experiment-card">
              <span class="pill pill-success">Flujo #1 más evaluado</span>
              <div style="font-weight:700;margin:.35rem 0;">Authorization Code + PKCE (S256)</div>
              <ol class="styled-list small" style="padding-left:1.1rem;">
                <li>Genera <code>code_verifier</code> (43–128 chars) + <code>code_challenge = BASE64URL(SHA-256)</code> sin <code>=</code> + <code>state</code>.</li>
                <li>Abre <code>GET /authorize?response_type=code&amp;code_challenge=...&amp;code_challenge_method=S256&amp;state=...</code> con DevTools <em>Preserve log</em>.</li>
                <li>Valida que el <code>state</code> que vuelve en el <code>302 Location</code> sea igual y copia <code>?code=</code>.</li>
                <li>Ejecuta <code>POST /token</code> enviando <code>code</code> + <code>code_verifier</code> + <code>redirect_uri</code> exacta (sin <code>client_secret</code> si es público).</li>
                <li>Verifica <code>Cache-Control: no-store</code>, decodifica el JWT y consume <code>/api/profile</code> y <code>/api/products</code> con <code>Authorization: Bearer</code>.</li>
                <li>Ante <code>401</code> expirado → <code>POST /token</code> con <code>grant_type=refresh_token</code> (verifica rotación).</li>
              </ol>
            </div>

            <div class="experiment-card">
              <span class="pill pill-info">M2M / Confidencial</span>
              <div style="font-weight:700;margin:.35rem 0;">Client Credentials vs. Auth Code</div>
              <ol class="styled-list small" style="padding-left:1.1rem;">
                <li><strong>¿Hay usuario humano?</strong> Sí → <code>Auth Code (+ PKCE)</code>. No (microservicio/cron) → <code>Client Credentials</code>.</li>
                <li>En Client Credentials ve directo a <code>POST /token</code> con <code>Authorization: Basic base64(id:secret)</code> y <code>grant_type=client_credentials</code>.</li>
                <li>Confirma que <strong>NO devuelve <code>refresh_token</code></strong> (RFC 6749 §4.4.3).</li>
                <li>En Auth Code confidencial, el <code>client_secret</code> viaja <strong>solo</strong> en back-channel <code>POST /token</code>, nunca en el navegador.</li>
              </ol>
            </div>

            <div class="experiment-card">
              <span class="pill pill-warn">TV / CLI / RFC 8628</span>
              <div style="font-weight:700;margin:.35rem 0;">Device Code (Polling controlado)</div>
              <ol class="styled-list small" style="padding-left:1.1rem;">
                <li><code>POST /device_authorization</code> → obtienes <code>device_code</code> (privado), <code>user_code</code> (pantalla), <code>verification_uri</code> e <code>interval</code>.</li>
                <li>Poll antes de aprobar → <code>400 authorization_pending</code> (normal, seguir esperando).</li>
                <li>Poll muy rápido → <code>400 slow_down</code> (debes sumar <code>+5s</code> al intervalo).</li>
                <li>Aprueba <code>user_code</code> en el navegador secundario → siguiente poll devuelve <code>200 OK</code> con tokens.</li>
              </ol>
            </div>

            <div class="experiment-card" style="border-color:rgba(239,68,68,.5);">
              <span class="pill pill-danger">Preguntas Trampa / Deprecados</span>
              <div style="font-weight:700;margin:.35rem 0;">Implicit y ROPC (OAuth 2.1)</div>
              <ol class="styled-list small" style="padding-left:1.1rem;">
                <li>Si ves <code>response_type=token</code> o <code>#access_token=</code> en URL → es <strong>Implicit (deprecado)</strong>: fuga en historial/XSS, sin PKCE, sin <code>refresh_token</code> → migrar a <strong>Code + PKCE</strong>.</li>
                <li>Si ves <code>grant_type=password</code> con <code>username/password</code> → es <strong>ROPC (eliminado en 2.1)</strong>: el cliente ve la clave y rompe MFA/Passkeys → migrar a <strong>PKCE</strong> (con usuario) o <strong>Client Credentials</strong> (sin usuario).</li>
              </ol>
            </div>
          </div>
        </div>

        <div class="subcard" style="margin-bottom:1rem;">
          <h3>2. Diagnóstico Instantáneo: "Si ves este error, tu siguiente paso es..."</h3>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Síntoma / Código que ves</th><th>Causa más probable</th><th>Siguiente paso exacto</th></tr></thead>
              <tbody>
                <tr><td><code>400 invalid_grant</code> en <code>POST /token</code></td><td>1) Reusaste un <code>code</code> ya canjeado; 2) <code>code_verifier</code> no coincide con <code>code_challenge</code>; 3) <code>redirect_uri</code> difiere en 1 carácter; 4) <code>refresh_token</code> rotado/revocado.</td><td>Comprueba el par en la pestaña <strong>Generador PKCE → Verificador</strong> o reinicia desde <code>/authorize</code> para obtener un <code>code</code> fresco.</td></tr>
                <tr><td><code>400 invalid_request</code> en <code>/authorize</code></td><td><code>redirect_uri</code> no coincide exactamente con la registrada (o falta <code>response_type</code>/<code>client_id</code>).</td><td>Usa el <strong>Auditor de URL OAuth</strong> y verifica <code>redirect_uri</code> exacta (ej. <code>https://www.tryhackme.com</code>).</td></tr>
                <tr><td><code>401 Unauthorized</code> en <code>/api/*</code></td><td>Token expirado (<code>exp</code>), firma inválida, revocado o falta header <code>Authorization: Bearer</code>.</td><td>Pega el token en <strong>Decodificador JWT</strong> para revisar <code>exp</code>; si expiró, renueva con <code>grant_type=refresh_token</code>.</td></tr>
                <tr><td><code>403 Forbidden (insufficient_scope)</code></td><td>El token es válido, pero no contiene el scope exigido (<code>profile:read</code> o <code>products:read</code>).</td><td>Revisa el claim <code>scope</code> en el <strong>Decodificador JWT</strong> y solicita un nuevo token con el scope faltante.</td></tr>
                <tr><td><code>400 authorization_pending</code> / <code>slow_down</code></td><td>Estás en Device Code (RFC 8628): el usuario aún no aprueba o hiciste polling más rápido que <code>interval</code>.</td><td>Espera el intervalo (<code>+5s</code> si salió <code>slow_down</code>) y aprueba <code>user_code</code> en <code>verification_uri</code>.</td></tr>
                <tr><td><code>state</code> devuelto distinto al enviado</td><td>Posible ataque CSRF / Login Fixation o mezcla de dos sesiones.</td><td><strong>Aborta el intercambio</strong>; nunca canjees un <code>code</code> si <code>state</code> no coincide exactamente.</td></tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="subcard">
          <h3>3. Flash-Hints: Preguntas Trampa Típicas de Examen (clic para revelar respuesta)</h3>
          <div class="practice-stack" style="margin-top:.5rem;">
            <details class="flash-hint">
              <summary>¿Cuál es la diferencia exacta entre 401 Unauthorized y 403 Forbidden en un Resource Server OAuth 2.0?</summary>
              <p><strong>401 (<code>invalid_token</code>):</strong> falta el token, la firma es inválida, fue revocado o ya expiró (el cliente debe renovar/re-autenticar). <strong>403 (<code>insufficient_scope</code>):</strong> el token es auténtico y vigente, pero no tiene el <code>scope</code> necesario para ese endpoint (ej. tiene <code>profile:read</code> pero intenta leer <code>/api/products</code> que exige <code>products:read</code>).</p>
            </details>
            <details class="flash-hint">
              <summary>¿Por qué PKCE reemplaza la necesidad de client_secret en SPA/Móvil, pero NO convierte un cliente público en confidencial?</summary>
              <p>PKCE no autentica la identidad estática de la aplicación; solo garantiza mediante <code>SHA-256</code> que <strong>la misma instancia que inició <code>/authorize</code> es la que canjea el <code>code</code> en <code>/token</code></strong>, bloqueando el robo de códigos por apps maliciosas o logs.</p>
            </details>
            <details class="flash-hint">
              <summary>¿Por qué Client Credentials NO debe emitir refresh_token según RFC 6749 §4.4.3?</summary>
              <p>Porque no existe un Resource Owner humano al que ahorrarle volver a iniciar sesión. Cuando el <code>access_token</code> expira, el microservicio simplemente repite <code>POST /token</code> con sus propias credenciales de cliente.</p>
            </details>
            <details class="flash-hint">
              <summary>¿Qué ocurre si un atacante intenta reutilizar un authorization_code o un refresh_token ya rotado?</summary>
              <p><strong>Authorization code:</strong> el AS responde <code>400 invalid_grant</code> y (RFC 6749 §4.1.2) debe revocar los tokens ya emitidos con ese código. <strong>Refresh token rotado:</strong> el AS detecta el reuso y revoca <strong>toda la familia de tokens</strong> de esa sesión (RFC 9700 / OAuth 2.1).</p>
            </details>
            <details class="flash-hint">
              <summary>En Chrome DevTools, ¿qué dos cosas NUNCA debes ver en la URL durante Authorization Code + PKCE?</summary>
              <p>1) <strong><code>code_verifier</code></strong> (solo viaja en el body de <code>POST /token</code>; en la URL solo va su hash <code>code_challenge</code>). 2) <strong><code>access_token</code> o <code>refresh_token</code></strong> (nunca en <code>?query</code> ni en <code>#fragment</code>; solo en la respuesta JSON de <code>POST /token</code> con <code>Cache-Control: no-store</code>).</p>
            </details>
          </div>
        </div>
      </div>

      <!-- TAB 6: Referencias Rápidas -->
      <div class="tool-pane" id="pane-refs">
        <div class="subcard" style="margin-bottom:1rem;">
          <div class="section-head">
            <h3>Buscador Rápido de Referencias para Examen</h3>
            <input id="ref-search" type="text" style="max-width:340px;" placeholder="Filtrar: 401, 403, PKCE, state, slow_down, ROPC..." />
          </div>
          <p class="muted small" style="margin:0;">Filtra en tiempo real cualquier parámetro, código HTTP, flujo o ataque OAuth 2.0 / 2.1.</p>
        </div>

        <div class="subcard" style="margin-bottom:1rem;">
          <h3>1. Parámetros Esenciales OAuth 2.0 / 2.1</h3>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Parámetro</th><th>Ubicación HTTP</th><th>Flujos</th><th>Regla clave</th></tr></thead>
              <tbody id="ref-params-body"></tbody>
            </table>
          </div>
        </div>

        <div class="subcard" style="margin-bottom:1rem;">
          <h3>2. Códigos HTTP y Errores OAuth Más Evaluados</h3>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Status / Error</th><th>Endpoint</th><th>Significado exacto y acción esperada</th></tr></thead>
              <tbody id="ref-codes-body"></tbody>
            </table>
          </div>
        </div>

        <div class="grid-2">
          <div class="subcard">
            <h3>3. Árbol de Decisión Rápido (¿Qué flujo elijo?)</h3>
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Escenario del examen</th><th>Flujo correcto</th><th>Justificación</th></tr></thead>
                <tbody id="ref-decision-body"></tbody>
              </table>
            </div>
          </div>

          <div class="subcard">
            <h3>4. Matriz de Ataques y Mitigaciones</h3>
            <div class="table-wrap">
              <table class="data-table">
                <thead><tr><th>Ataque / Riesgo</th><th>Defensa estándar OAuth 2.0 / 2.1</th></tr></thead>
                <tbody id="ref-attacks-body"></tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    `;

    // Wire Subtabs
    container.querySelectorAll('.tool-tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        container.querySelectorAll('.tool-tab').forEach((b) => b.classList.remove('active'));
        container.querySelectorAll('.tool-pane').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        const target = container.querySelector(`#pane-${btn.getAttribute('data-tab')}`);
        if (target) target.classList.add('active');
      });
    });

    // --- PKCE Tool ---
    const updatePkceFromVerifier = async () => {
      const v = container.querySelector('#t-pkce-verifier').value.trim();
      const ch = v ? await C.sha256Base64Url(v) : '';
      container.querySelector('#t-pkce-challenge').value = ch;
      sharedContext.codeVerifier = v;
      sharedContext.codeChallenge = ch;
      const validLen = v.length >= 43 && v.length <= 128;
      container.querySelector('#t-pkce-stats').innerHTML = `
        <div><strong>Longitud code_verifier:</strong> ${v.length} chars ${validLen ? '(Válido RFC 7636: 43–128)' : '(Fuera de rango 43–128)'}</div>
        <div><strong>Longitud code_challenge (S256):</strong> ${ch.length} chars Base64URL sin "="</div>
      `;
      refreshSnippets();
    };

    const generatePkce = async () => {
      const bytes = Number(container.querySelector('#t-pkce-bytes').value) || 32;
      const v = C.randomBase64Url(bytes).slice(0, 128);
      const st = C.randomBase64Url(16);
      container.querySelector('#t-pkce-verifier').value = v;
      container.querySelector('#t-pkce-state').value = st;
      sharedContext.state = st;
      await updatePkceFromVerifier();
    };

    container.querySelector('#t-pkce-gen').addEventListener('click', generatePkce);
    container.querySelector('#t-pkce-verifier').addEventListener('input', updatePkceFromVerifier);
    container.querySelector('#t-copy-verifier').addEventListener('click', (e) => copyWithFeedback(e.target, container.querySelector('#t-pkce-verifier').value));
    container.querySelector('#t-copy-challenge').addEventListener('click', (e) => copyWithFeedback(e.target, container.querySelector('#t-pkce-challenge').value));
    container.querySelector('#t-copy-state').addEventListener('click', (e) => copyWithFeedback(e.target, container.querySelector('#t-pkce-state').value));

    container.querySelector('#t-verify-load').addEventListener('click', () => {
      container.querySelector('#t-verify-v').value = container.querySelector('#t-pkce-verifier').value;
      container.querySelector('#t-verify-c').value = container.querySelector('#t-pkce-challenge').value;
    });

    container.querySelector('#t-verify-btn').addEventListener('click', async () => {
      const v = container.querySelector('#t-verify-v').value.trim();
      const c = container.querySelector('#t-verify-c').value.trim();
      const out = container.querySelector('#t-verify-result');
      if (!v || !c) {
        out.className = 'alert alert-warn';
        out.textContent = 'Completa ambos campos.';
        return;
      }
      const computed = await C.sha256Base64Url(v);
      if (computed === c) {
        out.className = 'alert alert-info';
        out.innerHTML = `<strong>✅ COINCIDE (PKCE S256 válido):</strong> <code>BASE64URL(SHA-256(verifier))</code> es idéntico al <code>code_challenge</code>.`;
      } else {
        out.className = 'alert alert-danger';
        out.innerHTML = `<strong>❌ NO COINCIDE (400 invalid_grant):</strong><br/>Calculado: <code>${esc(computed)}</code><br/>Esperado: <code>${esc(c)}</code>`;
      }
    });

    // --- JWT Tool ---
    const runJwtDecode = () => {
      const res = decodeJwtWithAudit(container.querySelector('#t-jwt-in').value);
      const findingsEl = container.querySelector('#t-jwt-findings');
      if (!res.ok) {
        findingsEl.innerHTML = `<div class="alert alert-warn" style="margin:0;">${esc(res.error)}</div>`;
        container.querySelector('#t-jwt-header').textContent = '—';
        container.querySelector('#t-jwt-payload').textContent = '—';
        container.querySelector('#t-jwt-meta').textContent = '—';
        return;
      }
      findingsEl.innerHTML = res.findings
        .map((f) => `<div class="alert alert-${f.level === 'danger' ? 'danger' : f.level === 'warn' ? 'warn' : 'info'}" style="margin:0;">${esc(f.msg)}</div>`)
        .join('');
      container.querySelector('#t-jwt-header').textContent = JSON.stringify(res.header, null, 2);
      container.querySelector('#t-jwt-payload').textContent = JSON.stringify(res.payload, null, 2);
      container.querySelector('#t-jwt-meta').textContent = JSON.stringify(
        { iat_local: res.iatHuman, exp_local: res.expHuman, signature: res.signature },
        null,
        2
      );
    };

    container.querySelector('#t-jwt-decode').addEventListener('click', runJwtDecode);
    container.querySelector('#t-jwt-clear').addEventListener('click', () => {
      container.querySelector('#t-jwt-in').value = '';
      runJwtDecode();
    });
    container.querySelector('#t-jwt-sample').addEventListener('click', () => {
      const now = Math.floor(Date.now() / 1000);
      const h = C.base64UrlFromString(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'exam-key-1' }));
      const p = C.base64UrlFromString(JSON.stringify({
        iss: 'http://172.29.81.80:8000',
        aud: 'http://172.29.81.80:8001',
        sub: 'estudiante.grupo5',
        client_id: 'cli_1e8abd8695bcaafb',
        scope: 'profile:read products:read',
        iat: now,
        exp: now + 300,
      }));
      container.querySelector('#t-jwt-in').value = `${h}.${p}.demo_signature_placeholder_not_real`;
      runJwtDecode();
    });

    // --- Crypto / SHA-256 / Base64 / Basic ---
    const runHashCalc = async () => {
      const txt = container.querySelector('#t-hash-in').value;
      if (!txt) {
        container.querySelector('#t-hash-out').textContent = 'Escribe texto arriba para calcular en tiempo real...';
        return;
      }
      const [hex, b64Hash, b64uHash] = await Promise.all([
        C.sha256Hex(txt),
        C.sha256Base64(txt),
        C.sha256Base64Url(txt),
      ]);
      const b64Raw = btoa(unescape(encodeURIComponent(txt)));
      const b64uRaw = C.base64UrlFromString(txt);
      const urlEnc = encodeURIComponent(txt);
      container.querySelector('#t-hash-out').innerHTML = `
        <div><strong>SHA-256 (Base64URL sin '=' · PKCE):</strong> ${esc(b64uHash)}</div>
        <div><strong>SHA-256 (Hex):</strong> ${esc(hex)}</div>
        <div><strong>SHA-256 (Base64):</strong> ${esc(b64Hash)}</div>
        <hr style="border:none;border-top:1px solid #263248;margin:.45rem 0;" />
        <div><strong>Base64 Encode:</strong> ${esc(b64Raw)}</div>
        <div><strong>Base64URL Encode:</strong> ${esc(b64uRaw)}</div>
        <div><strong>URL Encode:</strong> ${esc(urlEnc)}</div>
      `;
    };
    container.querySelector('#t-hash-in').addEventListener('input', runHashCalc);
    container.querySelector('#t-b64-decode-btn').addEventListener('click', () => {
      try {
        const decoded = C.decodeBase64UrlToString(container.querySelector('#t-hash-in').value.trim());
        container.querySelector('#t-hash-out').innerHTML = `<strong>Decodificado Base64/Base64URL:</strong><br/>${esc(decoded)}`;
      } catch (e) {
        container.querySelector('#t-hash-out').textContent = `Error decodificando Base64: ${e.message}`;
      }
    });
    container.querySelector('#t-url-decode-btn').addEventListener('click', () => {
      try {
        const decoded = decodeURIComponent(container.querySelector('#t-hash-in').value.trim());
        container.querySelector('#t-hash-out').innerHTML = `<strong>URL Decoded:</strong><br/>${esc(decoded)}`;
      } catch (e) {
        container.querySelector('#t-hash-out').textContent = `Error URL Decode: ${e.message}`;
      }
    });

    const updateBasic = () => {
      const id = container.querySelector('#t-basic-id').value;
      const sec = container.querySelector('#t-basic-sec').value;
      container.querySelector('#t-basic-header').value = `Basic ${btoa(`${id}:${sec}`)}`;
    };
    container.querySelector('#t-basic-id').addEventListener('input', updateBasic);
    container.querySelector('#t-basic-sec').addEventListener('input', updateBasic);
    container.querySelector('#t-copy-basic').addEventListener('click', (e) => copyWithFeedback(e.target, `Authorization: ${container.querySelector('#t-basic-header').value}`));
    container.querySelector('#t-basic-dec-in').addEventListener('input', (e) => {
      const raw = e.target.value.trim().replace(/^Basic\s+/i, '');
      const out = container.querySelector('#t-basic-dec-out');
      if (!raw) {
        out.textContent = 'Pega un valor Basic para decodificarlo...';
        return;
      }
      try {
        const dec = atob(raw);
        const sep = dec.indexOf(':');
        out.innerHTML =
          sep !== -1
            ? `<div><strong>client_id:</strong> ${esc(dec.slice(0, sep))}</div><div><strong>client_secret:</strong> ${esc(dec.slice(sep + 1))}</div>`
            : `<div><strong>Decodificado:</strong> ${esc(dec)}</div>`;
      } catch {
        out.textContent = 'Base64 inválido.';
      }
    });
    updateBasic();

    // --- URL Auditor ---
    const runUrlAudit = () => {
      const res = auditOAuthUrl(container.querySelector('#t-url-in').value);
      const alertsEl = container.querySelector('#t-url-alerts');
      if (!res) return;
      if (res.error) {
        alertsEl.innerHTML = `<div class="alert alert-danger" style="margin:0;">${esc(res.error)}</div>`;
        return;
      }
      alertsEl.innerHTML = (res.alerts.length ? res.alerts : [{ level: 'info', text: `Endpoint detectado: ${res.originPath}` }])
        .map((a) => `<div class="alert alert-${a.level === 'danger' ? 'danger' : a.level === 'warn' ? 'warn' : 'info'}" style="margin:0;">${esc(a.text)}</div>`)
        .join('');
      container.querySelector('#t-url-query').textContent = Object.keys(res.query).length
        ? JSON.stringify(res.query, null, 2)
        : '(sin parámetros de query)';
      container.querySelector('#t-url-frag').textContent = Object.keys(res.fragment).length
        ? JSON.stringify(res.fragment, null, 2)
        : '(sin parámetros de fragmento #)';
    };
    container.querySelector('#t-url-analyze').addEventListener('click', runUrlAudit);
    container.querySelector('#t-url-sample-good').addEventListener('click', () => {
      container.querySelector('#t-url-in').value =
        `http://172.29.81.80:8000/authorize?response_type=code&client_id=cli_1e8abd8695bcaafb&redirect_uri=https%3A%2F%2Fwww.tryhackme.com&scope=profile%3Aread%20products%3Aread&state=${encodeURIComponent(sharedContext.state || 'st_12345')}&code_challenge=${encodeURIComponent(sharedContext.codeChallenge || 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')}&code_challenge_method=S256`;
      runUrlAudit();
    });
    container.querySelector('#t-url-sample-bad').addEventListener('click', () => {
      container.querySelector('#t-url-in').value =
        'https://www.tryhackme.com/#access_token=eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MSJ9.&token_type=Bearer&expires_in=3600';
      runUrlAudit();
    });

    // --- Snippets Generator ---
    let activeSnipKey = 'curlCode';
    function refreshSnippets() {
      const snips = buildSnippets({
        authServer: container.querySelector('#s-as').value,
        resourceServer: container.querySelector('#s-rs').value,
        clientId: container.querySelector('#s-cid').value,
        redirectUri: container.querySelector('#s-redir').value,
        scopes: container.querySelector('#s-scopes').value,
        authCode: container.querySelector('#s-code').value,
        codeVerifier: sharedContext.codeVerifier,
        codeChallenge: sharedContext.codeChallenge,
        state: sharedContext.state,
        accessToken: sharedContext.accessToken,
        refreshToken: sharedContext.refreshToken,
      });
      container.querySelector('#s-code-out').textContent = snips[activeSnipKey];
    }

    container.querySelectorAll('.snip-tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        container.querySelectorAll('.snip-tab').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        activeSnipKey = btn.getAttribute('data-snip');
        refreshSnippets();
      });
    });
    ['#s-as', '#s-rs', '#s-cid', '#s-redir', '#s-scopes', '#s-code'].forEach((sel) => {
      container.querySelector(sel).addEventListener('input', refreshSnippets);
    });
    container.querySelector('#s-copy-btn').addEventListener('click', (e) => {
      copyWithFeedback(e.target, container.querySelector('#s-code-out').textContent);
    });

    // --- References Filter ---
    function renderRefs(filter = '') {
      const q = filter.trim().toLowerCase();
      const match = (obj) => !q || Object.values(obj).join(' ').toLowerCase().includes(q);

      container.querySelector('#ref-params-body').innerHTML = REFERENCES.params
        .filter(match)
        .map((r) => `<tr><td><code>${esc(r.name)}</code></td><td>${esc(r.where)}</td><td>${esc(r.flows)}</td><td>${esc(r.detail)}</td></tr>`)
        .join('');

      container.querySelector('#ref-codes-body').innerHTML = REFERENCES.httpCodes
        .filter(match)
        .map((r) => `<tr><td><code>${esc(r.code)}</code></td><td>${esc(r.context)}</td><td>${esc(r.meaning)}</td></tr>`)
        .join('');

      container.querySelector('#ref-decision-body').innerHTML = REFERENCES.decisionMatrix
        .filter(match)
        .map((r) => `<tr><td>${esc(r.scenario)}</td><td><strong>${esc(r.flow)}</strong></td><td>${esc(r.why)}</td></tr>`)
        .join('');

      container.querySelector('#ref-attacks-body').innerHTML = REFERENCES.attacks
        .filter(match)
        .map((r) => `<tr><td><strong>${esc(r.attack)}</strong></td><td>${esc(r.defense)}</td></tr>`)
        .join('');
    }
    container.querySelector('#ref-search').addEventListener('input', (e) => renderRefs(e.target.value));
    renderRefs();

    // Init PKCE & Snippets
    generatePkce();

    return {
      openSubTab: (tabName) => {
        const btn = container.querySelector(`.tool-tab[data-tab="${tabName}"]`);
        if (btn) btn.click();
      },
      syncTokenToJwtTool: (jwt) => {
        if (!jwt) return;
        container.querySelector('#t-jwt-in').value = jwt;
        runJwtDecode();
        refreshSnippets();
      },
    };
  }

  global.OAuthExamTools = { renderExamTools, decodeJwtWithAudit };
})(window);
