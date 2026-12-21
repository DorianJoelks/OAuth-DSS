'use strict';

module.exports = {
  id: 'auth-code-pkce',
  title: 'Authorization Code + PKCE (S256)',
  subtitle: 'Estándar moderno obligatorio en OAuth 2.1 para clientes públicos (SPA, móvil, CLI) y recomendado para todos los clientes.',
  rfc: 'RFC 7636 · RFC 6749 · OAuth 2.1 / RFC 9700',
  statusBadge: 'VIGENTE · RECOMENDADO (OAuth 2.1)',
  statusType: 'recommended',
  grantTypeLabel: 'grant_type=authorization_code + PKCE S256',
  practiceMode: 'pkce',
  usesBrowserRedirect: true,
  needsConfidentialSecretInMock: false,

  analogyHtml:
    'Imagina que dejas tu abrigo en un guardarropa sin poder guardar una llave fija en tu bolsillo (cliente público). Antes de entregarlo, inventas una <strong>contraseña secreta efímera</strong> (<code>code_verifier</code>), le sacas una <strong>huella irreversible</strong> (<code>code_challenge = SHA-256</code>) y le entregas solo esa huella al encargado. Cuando el encargado te da un ticket numerado (<code>authorization_code</code>), aunque un ladrón intercepte el ticket en el camino, <strong>no podrá reclamar el abrigo (<code>access_token</code>)</strong> porque no conoce la contraseña original cuya huella coincide con el ticket.',

  statusRationaleHtml:
    '<strong>¿Por qué está vigente y es obligatorio en OAuth 2.1?</strong> Los clientes públicos (SPA en navegador, apps móviles, CLIs) no pueden guardar un <code>client_secret</code> porque cualquiera puede inspeccionar su código o binario. PKCE (<em>Proof Key for Code Exchange</em>) crea un secreto dinámico por transacción que vincula criptográficamente la solicitud inicial <code>/authorize</code> con el intercambio <code>POST /token</code>, mitigando el secuestro de <code>authorization_code</code>.',

  roles: [
    { role: 'Resource Owner', description: 'El usuario humano que inicia sesión y aprueba los scopes profile:read y products:read en el Authorization Server.' },
    { role: 'Client (Público — Grupo 5)', description: 'Aplicación identificada con cli_1e8abd8695bcaafb sin client_secret. Genera code_verifier y code_challenge S256 en memoria.' },
    { role: 'Authorization Server (:8000)', description: 'Autentica al usuario, almacena code_challenge asociado al code y verifica SHA-256(code_verifier) en POST /token.' },
    { role: 'Resource Server (:8001)', description: 'Valida Authorization: Bearer <access_token>, firma/expiración y scopes antes de responder /api/profile y /api/products.' },
  ],

  transportMatrix: [
    { param: 'code_challenge + code_challenge_method=S256', location: 'Query string (GET /authorize)', sensitive: false, note: 'Hash SHA-256 en Base64URL sin "=". Viaja por el navegador sin exponer el secreto original.' },
    { param: 'state', location: 'Query string (ida y vuelta)', sensitive: false, note: 'Valor aleatorio por sesión para prevenir CSRF / Login Fixation en el callback.' },
    { param: 'authorization_code', location: 'Query string (302 Location)', sensitive: true, note: 'Corto plazo y de un solo uso (single-use). Sin code_verifier no sirve para obtener tokens.' },
    { param: 'code_verifier', location: 'POST /token Body (x-www-form-urlencoded)', sensitive: true, note: 'Secreto de 43-128 chars. NUNCA debe aparecer en URL, query string ni logs.' },
    { param: 'access_token & refresh_token', location: 'POST /token JSON Response', sensitive: true, note: 'Nacen en back-channel/XHR con Cache-Control: no-store. El refresh_token rota en cada uso.' },
    { param: 'Authorization: Bearer <token>', location: 'HTTP Header hacia :8001', sensitive: true, note: 'Única forma segura de presentar el access_token al Resource Server (RFC 6750).' },
  ],

  diagramActors: [
    { id: 'user', label: 'Resource Owner', sub: 'Usuario + Navegador', color: '#a855f7' },
    { id: 'client', label: 'Client (Grupo 5)', sub: 'Público + PKCE S256', color: '#38bdf8' },
    { id: 'as', label: 'Authorization Server', sub: ':8000 (/authorize, /token)', color: '#22c55e' },
    { id: 'rs', label: 'Resource Server', sub: ':8001 (/api/*)', color: '#f59e0b' },
  ],

  diagramSteps: [
    {
      from: 'client',
      to: 'client',
      label: 'Generar code_verifier, S256(code_verifier) y state',
      channel: 'Local (Web Crypto API)',
      tokenEvent: 'Nace code_verifier (en memoria) + code_challenge',
      detail: 'El cliente crea 32 bytes aleatorios Base64URL (43 chars) como code_verifier y calcula code_challenge = BASE64URL(SHA-256(code_verifier)) sin relleno "=".',
    },
    {
      from: 'user',
      to: 'as',
      label: 'GET /authorize?response_type=code&code_challenge=...&S256',
      channel: 'Front-channel (Navegador Query)',
      tokenEvent: 'Viaja code_challenge (NUNCA code_verifier)',
      detail: 'El navegador abre /authorize con client_id, redirect_uri, scope, state y code_challenge. El usuario se autentica y aprueba permisos.',
    },
    {
      from: 'as',
      to: 'user',
      label: '302 Found → Location: redirect_uri?code=...&state=...',
      channel: 'Front-channel (HTTP 302)',
      tokenEvent: 'Nace authorization_code (single-use)',
      detail: 'El AS redirige a tryhackme.com o localhost:3002/callback entregando únicamente el authorization_code y el mismo state. Aún no existe access_token.',
    },
    {
      from: 'client',
      to: 'as',
      label: 'POST /token (code + code_verifier + redirect_uri)',
      channel: 'Back-channel (POST Body)',
      tokenEvent: 'Muere authorization_code · Nacen access_token + refresh_token',
      detail: 'El cliente envía el code y el code_verifier original en el cuerpo x-www-form-urlencoded. El AS verifica SHA-256(code_verifier) == code_challenge, invalida el code y emite tokens con Cache-Control: no-store.',
    },
    {
      from: 'client',
      to: 'rs',
      label: 'GET /api/profile y /api/products (Authorization: Bearer)',
      channel: 'HTTP Header (RFC 6750)',
      tokenEvent: 'Validación de firma, exp y scopes',
      detail: 'El Resource Server verifica firma JWT/introspección, expiración (401 si expiró) y scopes profile:read / products:read (403 si falta scope).',
    },
    {
      from: 'client',
      to: 'as',
      label: 'POST /token (grant_type=refresh_token)',
      channel: 'Back-channel (Tras 401)',
      tokenEvent: 'Rotación: muere refresh_token viejo · nace nuevo par',
      detail: 'Cuando el access_token expira (401 Unauthorized), el cliente presenta refresh_token para obtener un nuevo access_token y un refresh_token rotado.',
    },
  ],

  experiments: [
    {
      tag: 'PKCE Integrity',
      title: 'Prueba de fallo: alterar code_verifier',
      steps: 'Completa el paso A, obtén un auth_code válido y pulsa "Experimento: enviar code_verifier alterado".',
      expected: 'HTTP 400 invalid_grant. Demuestra que un atacante que intercepte el code no puede canjearlo sin el verifier.',
    },
    {
      tag: 'Replay Attack',
      title: 'Reusar un authorization_code ya canjeado',
      steps: 'Tras un intercambio 200 OK exitoso, vuelve a enviar el mismo auth_code a POST /token.',
      expected: 'HTTP 400 invalid_grant. En modo Mock (RFC 6749 §4.1.2), además revoca el access_token emitido previamente.',
    },
    {
      tag: 'Redirect Tampering',
      title: 'Alterar redirect_uri en POST /token',
      steps: 'Usa el botón "Experimento: alterar redirect_uri en /token" con un code válido.',
      expected: 'HTTP 400 invalid_grant porque redirect_uri debe coincidir carácter por carácter con /authorize.',
    },
    {
      tag: 'Scope & 401 Rotation',
      title: 'Token sin products:read + Expiración 401 + Reuso de refresh_token',
      steps: '1) Solicita solo scope "profile:read" y llama /api/products (debe dar 403). 2) Simula expiración (401), renueva con refresh_token y luego pulsa "Probar reuso de refresh anterior".',
      expected: '403 insufficient_scope en /api/products, 401 tras expiración y revocación completa de la familia si se reusa el refresh_token rotado.',
    },
  ],

  devtools: {
    tabs: [
      '<strong>Network:</strong> Activa <code>Preserve log</code> y <code>Disable cache</code> ANTES de abrir <code>/authorize</code> para no perder la respuesta <code>302 Found</code>.',
      '<strong>Filtros recomendados:</strong> Filtra por <code>authorize</code>, <code>token</code>, <code>callback</code> o <code>api/</code> en la barra de búsqueda de Network.',
      '<strong>Application:</strong> Revisa <code>Local Storage</code>, <code>Session Storage</code> y <code>Cookies</code> para auditar si algún token quedó persistido en storage accesible por JS.',
      '<strong>Console:</strong> Verifica que la app no imprima <code>code_verifier</code>, <code>access_token</code> ni <code>refresh_token</code> en logs del navegador.',
    ],
    checks: [
      'En <code>GET /authorize</code>: verifica en <em>Query String Parameters</em> <code>code_challenge</code> y <code>code_challenge_method=S256</code>.',
      'En la redirección tras consentimiento: status <code>302 Found</code> y header de respuesta <code>Location: ...?code=...&state=...</code>.',
      'En <code>POST /token</code>: status <code>200 OK</code>, request header <code>Content-Type: application/x-www-form-urlencoded</code> y response header <code>Cache-Control: no-store</code>.',
      'En <code>GET /api/profile</code> y <code>/api/products</code>: request header <code>Authorization: Bearer &lt;token&gt;</code>; ante expiración, status <code>401 Unauthorized</code> con <code>WWW-Authenticate: Bearer ...</code>.',
    ],
    neverSee: [
      '<strong>NUNCA</strong> debe aparecer <code>code_verifier</code> en la URL ni en el query string de <code>GET /authorize</code>.',
      '<strong>NUNCA</strong> debe aparecer <code>access_token</code> ni <code>refresh_token</code> en la URL (ni en <code>?query</code> ni en <code>#fragment</code>) ni en el historial del navegador.',
      '<strong>NUNCA</strong> debe enviarse <code>client_secret</code> desde un cliente público como <code>cli_1e8abd8695bcaafb</code> (Grupo 5).',
      '<strong>NUNCA</strong> uses <code>code_challenge_method=plain</code> en producción; exige siempre <code>S256</code>.',
    ],
  },

  postmanBlocks: [
    {
      title: 'Pre-request Script (Postman) — Generar code_verifier, code_challenge S256 y state',
      description: 'Pégalo en la pestaña Pre-request Script del request GET /authorize para calcular PKCE S256 localmente sin herramientas externas.',
      code: `const toBase64Url = (wa) =>
  wa.toString(CryptoJS.enc.Base64)
    .replace(/\\+/g, '-')
    .replace(/\\//g, '_')
    .replace(/=+$/, '');

const codeVerifier = toBase64Url(CryptoJS.lib.WordArray.random(32));
const codeChallenge = toBase64Url(CryptoJS.SHA256(codeVerifier));
const state = toBase64Url(CryptoJS.lib.WordArray.random(16));

pm.environment.set('code_verifier', codeVerifier);
pm.environment.set('code_challenge', codeChallenge);
pm.environment.set('state', state);

console.log('code_challenge (S256):', codeChallenge);
console.log('state:', state);`,
    },
    {
      title: 'Post-response / Tests Script (Postman) — Guardar tokens y validar expires_in + Cache-Control',
      description: 'Pégalo en la pestaña Scripts → Post-response del request POST /token.',
      code: `pm.test('HTTP 200 Token emitido', () => pm.response.to.have.status(200));
pm.test('Cache-Control: no-store presente', () => {
  pm.expect((pm.response.headers.get('Cache-Control') || '').toLowerCase()).to.include('no-store');
});

const data = pm.response.json();
pm.test('access_token y expires_in válidos', () => {
  pm.expect(data.access_token).to.be.a('string').and.not.empty;
  pm.expect(data.expires_in).to.be.a('number').and.above(0);
});

pm.environment.set('access_token', data.access_token);
pm.environment.set('token_expires_at', String(Date.now() + data.expires_in * 1000));
if (data.refresh_token) {
  pm.environment.set('refresh_token', data.refresh_token);
}`,
    },
    {
      title: 'Post-response Script (Postman) — Auto-renovación ante 401 Unauthorized en /api/profile',
      description: 'Detecta 401 en el Resource Server y solicita un nuevo par de tokens rotados con refresh_token.',
      code: `if (pm.response.code === 401 && pm.environment.get('refresh_token')) {
  pm.sendRequest({
    url: pm.environment.get('auth_server') + pm.environment.get('token_path'),
    method: 'POST',
    header: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: {
      mode: 'urlencoded',
      urlencoded: [
        { key: 'grant_type', value: 'refresh_token' },
        { key: 'client_id', value: pm.environment.get('client_id') },
        { key: 'refresh_token', value: pm.environment.get('refresh_token') }
      ]
    }
  }, (err, res) => {
    if (!err && res.code === 200) {
      const d = res.json();
      pm.environment.set('previous_refresh_token', pm.environment.get('refresh_token'));
      pm.environment.set('access_token', d.access_token);
      if (d.refresh_token) pm.environment.set('refresh_token', d.refresh_token);
      console.log('Token renovado tras 401. Reintenta el request.');
    }
  });
}`,
    },
    {
      title: 'Comandos curl listos (Intercambio POST /token + Consumo de /api/profile y /api/products)',
      description: 'Sustituye <AUTH_CODE>, <CODE_VERIFIER> y <ACCESS_TOKEN> con los valores de tu sesión.',
      code: `# 1. Intercambiar authorization_code + code_verifier
curl -i -X POST "http://172.29.81.80:8000/token" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  --data-urlencode "grant_type=authorization_code" \\
  --data-urlencode "client_id=cli_1e8abd8695bcaafb" \\
  --data-urlencode "code=<AUTH_CODE>" \\
  --data-urlencode "redirect_uri=https://www.tryhackme.com" \\
  --data-urlencode "code_verifier=<CODE_VERIFIER>"

# 2. Consumir /api/profile y /api/products
curl -i "http://172.29.81.80:8001/api/profile" \\
  -H "Authorization: Bearer <ACCESS_TOKEN>"

curl -i "http://172.29.81.80:8001/api/products" \\
  -H "Authorization: Bearer <ACCESS_TOKEN>"`,
    },
  ],
};
