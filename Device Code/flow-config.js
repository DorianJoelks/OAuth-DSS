'use strict';

module.exports = {
  id: 'device-code',
  title: 'Device Authorization Grant (Device Code)',
  subtitle: 'Flujo para Smart TVs, consolas, IoT y herramientas CLI sin navegador interactivo o con entrada limitada.',
  rfc: 'RFC 8628 · OAuth 2.0 Device Authorization Grant',
  statusBadge: 'VIGENTE · TV / CLI / IoT',
  statusType: 'recommended',
  grantTypeLabel: 'urn:ietf:params:oauth:grant-type:device_code',
  practiceMode: 'device_code',
  usesBrowserRedirect: false,
  needsConfidentialSecretInMock: false,

  analogyHtml:
    'Es exactamente lo que ocurre cuando inicias sesión en <strong>YouTube o Netflix en un Smart TV</strong>: en lugar de escribir tu contraseña con las flechas del control remoto, el televisor pide un código corto (<code>user_code</code> como <code>WDJB-MJHT</code>) y te muestra una URL corta (<code>verification_uri</code>) o QR. Tú entras desde tu celular (dispositivo secundario con navegador), inicias sesión y apruebas el código mientras el televisor pregunta periódicamente (<em>polling</em>) cada <code>interval</code> segundos si ya fue autorizado.',

  statusRationaleHtml:
    '<strong>¿Por qué está vigente y qué cuidados exige?</strong> Resuelve la autenticación en dispositivos sin navegador ni teclado cómodo evitando el antipatrón de pedir contraseñas en el dispositivo. Su principal riesgo operativo es el <strong>phishing de Device Code</strong> (un atacante genera un <code>user_code</code> y engaña a la víctima para que lo apruebe), por lo que el AS debe mostrar claramente el nombre del cliente, los scopes y confirmar la intención del usuario.',

  roles: [
    { role: 'Device Client (TV / CLI)', description: 'Dispositivo con entrada limitada que inicia POST /device_authorization y hace polling respetando interval.' },
    { role: 'Secondary Device (Navegador/Móvil)', description: 'Dispositivo donde el Resource Owner abre verification_uri, inicia sesión y aprueba user_code.' },
    { role: 'Authorization Server (:8000)', description: 'Emite device_code + user_code, controla el rate-limiting (authorization_pending / slow_down) y emite tokens tras aprobación.' },
    { role: 'Resource Server (:8001)', description: 'Atiende las peticiones del dispositivo validando Authorization: Bearer <access_token>.' },
  ],

  transportMatrix: [
    { param: 'client_id + scope', location: 'POST /device_authorization Body', sensitive: false, note: 'El dispositivo solicita un par device_code / user_code sin redirect_uri.' },
    { param: 'user_code + verification_uri', location: 'Pantalla del dispositivo → Usuario', sensitive: false, note: 'Código corto fácil de digitar (evita letras confusas como 0/O, 1/I) con vida corta.' },
    { param: 'device_code', location: 'POST /token Body (Polling)', sensitive: true, note: 'Solo lo conoce el dispositivo; nunca se muestra al usuario.' },
    { param: 'authorization_pending / slow_down', location: 'HTTP 400 JSON en Polling', sensitive: false, note: 'Errores esperados de control de flujo RFC 8628 §3.5. Ante slow_down el cliente DEBE aumentar el intervalo (+5s).' },
    { param: 'access_token + refresh_token', location: 'HTTP 200 JSON al aprobar', sensitive: true, note: 'Se entregan en el siguiente poll exitoso tras la aprobación en verification_uri.' },
  ],

  diagramActors: [
    { id: 'device', label: 'Dispositivo TV / CLI', sub: 'Client sin navegador', color: '#38bdf8' },
    { id: 'as', label: 'Authorization Server', sub: ':8000 (/device_auth, /token)', color: '#22c55e' },
    { id: 'user', label: 'Usuario + Móvil', sub: 'verification_uri', color: '#a855f7' },
    { id: 'rs', label: 'Resource Server', sub: ':8001 (/api/*)', color: '#f59e0b' },
  ],

  diagramSteps: [
    {
      from: 'device',
      to: 'as',
      label: 'POST /device_authorization (client_id + scope)',
      channel: 'Back-channel (Dispositivo → AS)',
      tokenEvent: 'Solicitud de inicio de vinculación',
      detail: 'El dispositivo CLI/TV anuncia su client_id y los scopes deseados.',
    },
    {
      from: 'as',
      to: 'device',
      label: '200 OK → device_code, user_code, verification_uri, interval',
      channel: 'JSON Response',
      tokenEvent: 'Nacen device_code (secreto) y user_code (pantalla)',
      detail: 'El AS responde con el código corto para el usuario, la URL de verificación, el tiempo de expiración y el intervalo mínimo de polling (ej. 5s).',
    },
    {
      from: 'device',
      to: 'user',
      label: 'Muestra user_code + verification_uri (o QR) en pantalla',
      channel: 'Canal visual (fuera de banda)',
      tokenEvent: 'Separación física de dispositivos',
      detail: 'El usuario lee el código en la TV/terminal y abre la URL en su teléfono o PC.',
    },
    {
      from: 'user',
      to: 'as',
      label: 'Login + ingresar user_code y aprobar en verification_uri',
      channel: 'Navegador secundario (HTTPS)',
      tokenEvent: 'Autorización del Resource Owner',
      detail: 'El usuario autentica su cuenta en su dispositivo de confianza y aprueba (o deniega) el user_code.',
    },
    {
      from: 'device',
      to: 'as',
      label: 'Polling POST /token (device_code) → pending / slow_down / 200',
      channel: 'Back-channel Polling controlado',
      tokenEvent: 'Muere device_code · Nacen access_token + refresh_token',
      detail: 'Mientras el usuario no aprueba, el AS responde 400 authorization_pending (o slow_down si se pregunta muy rápido). Al aprobar, emite los tokens.',
    },
    {
      from: 'device',
      to: 'rs',
      label: 'GET /api/profile y /api/products (Authorization: Bearer)',
      channel: 'HTTP Header (RFC 6750)',
      tokenEvent: 'Dispositivo consume la API protegida',
      detail: 'El CLI o Smart TV ya puede consumir recursos protegidos y renovar su sesión con refresh_token.',
    },
  ],

  experiments: [
    {
      tag: 'Polling Pending',
      title: 'Hacer polling antes de autorizar el dispositivo',
      steps: 'Pulsa "1. Iniciar Device Authorization" y sin abrir verification_uri pulsa "Ejecutar 1 ciclo de polling".',
      expected: 'HTTP 400 con error: "authorization_pending". El dispositivo debe seguir esperando sin fallar.',
    },
    {
      tag: 'Rate Limiting',
      title: 'Provocar error slow_down (RFC 8628 §3.5)',
      steps: 'Pulsa "Experimento: 2 polls rápidos (provocar slow_down)" antes de aprobar el código.',
      expected: 'El segundo poll responde HTTP 400 error: "slow_down" e incrementa el intervalo obligatorio (+5s).',
    },
    {
      tag: 'User Denial',
      title: 'Denegar el dispositivo desde verification_uri',
      steps: 'Abre verification_uri, ingresa el user_code, pulsa "Denegar" y vuelve a ejecutar un poll.',
      expected: 'HTTP 400 error: "access_denied" y el device_code queda invalidado de inmediato.',
    },
  ],

  devtools: {
    tabs: [
      '<strong>Network (en la pestaña de verification_uri):</strong> Audita el formulario <code>POST /device</code> donde el usuario aprueba el <code>user_code</code>.',
      '<strong>Inspector HTTP / Postman Console (en el dispositivo):</strong> Observa la secuencia de respuestas <code>400 authorization_pending</code> → <code>400 slow_down</code> → <code>200 OK</code> con <code>Cache-Control: no-store</code>.',
    ],
    checks: [
      '<code>POST /device_authorization</code> devuelve <code>device_code</code>, <code>user_code</code>, <code>verification_uri</code>, <code>expires_in</code> e <code>interval</code>.',
      'Polling usa <code>grant_type=urn:ietf:params:oauth:grant-type:device_code</code>.',
      'Respuestas de espera usan código HTTP <code>400</code> con <code>error</code> estándar (<code>authorization_pending</code>, <code>slow_down</code>, <code>expired_token</code>, <code>access_denied</code>).',
    ],
    neverSee: [
      '<strong>NUNCA</strong> muestres el <code>device_code</code> en pantalla ni lo envíes al navegador secundario; allí solo va el <code>user_code</code>.',
      '<strong>NUNCA</strong> hagas polling agresivo ignorando <code>interval</code> o <code>slow_down</code> (riesgo de DoS al AS).',
      '<strong>NUNCA</strong> pidas la contraseña del usuario en la interfaz del televisor/CLI.',
    ],
  },

  postmanBlocks: [
    {
      title: '1. POST /device_authorization (curl)',
      description: 'Inicia el flujo desde el dispositivo (TV / CLI).',
      code: `curl -i -X POST "http://localhost:3004/mock/as/device_authorization" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  --data-urlencode "client_id=cli_1e8abd8695bcaafb" \\
  --data-urlencode "scope=profile:read products:read"`,
    },
    {
      title: '2. Polling POST /token con grant_type device_code (curl)',
      description: 'Ejecuta cada `interval` segundos hasta que el usuario apruebe en `verification_uri`.',
      code: `curl -i -X POST "http://localhost:3004/mock/as/token" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:device_code" \\
  --data-urlencode "device_code=<DEVICE_CODE>" \\
  --data-urlencode "client_id=cli_1e8abd8695bcaafb"`,
    },
    {
      title: 'Post-response Script (Postman) — Manejar authorization_pending, slow_down y 200 OK',
      description: 'Interpreta los estados oficiales de RFC 8628 y guarda tokens cuando se autoriza.',
      code: `const d = pm.response.json();
if (pm.response.code === 200 && d.access_token) {
  pm.environment.set('access_token', d.access_token);
  if (d.refresh_token) pm.environment.set('refresh_token', d.refresh_token);
  pm.test('Dispositivo autorizado', () => pm.expect(d.access_token).to.be.a('string'));
} else {
  pm.test('Estado RFC 8628 válido', () => {
    pm.expect(['authorization_pending', 'slow_down', 'access_denied', 'expired_token']).to.include(d.error);
  });
  console.log('Estado polling:', d.error, '—', d.error_description);
}`,
    },
  ],
};
