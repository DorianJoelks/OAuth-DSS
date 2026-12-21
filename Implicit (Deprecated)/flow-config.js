'use strict';

module.exports = {
  id: 'implicit-deprecated',
  title: 'Implicit Grant (DEPRECADO)',
  subtitle: 'Antipatrón histórico (response_type=token) eliminado en OAuth 2.1 por exponer el access_token directamente en la URL (#fragment).',
  rfc: 'RFC 6749 §4.2 (Obsoleto) · RFC 9700 §2.1.2 · Eliminado en OAuth 2.1',
  statusBadge: 'DEPRECADO · NO USAR EN PRODUCCIÓN',
  statusType: 'deprecated',
  grantTypeLabel: 'response_type=token (Sin /token)',
  practiceMode: 'implicit',
  usesBrowserRedirect: true,
  needsConfidentialSecretInMock: false,

  analogyHtml:
    'Imagina que pides la llave maestra de tu apartamento y, en lugar de entregarte un recibo cerrado que debes canjear con tu huella, el portero <strong>grita el código completo de tu cerradura por el megáfono del pasillo y lo escribe en la pizarra de entrada</strong> (la barra de direcciones del navegador <code>#access_token=...</code>). Cualquiera que pase detrás (historial del navegador, extensiones, scripts XSS o redirecciones abiertas) puede copiar la llave directamente y usarla sin ninguna prueba adicional.',

  statusRationaleHtml:
    '<strong>¿Por qué está DEPRECADO y cómo migrar?</strong> Nació en 2012 cuando los navegadores tenían restricciones CORS que dificultaban llamar a <code>POST /token</code> desde JavaScript. Hoy esas restricciones no existen. Implicit expone el <code>access_token</code> en la URL (fragmento <code>#</code>), no autentica al cliente, no tiene protección criptográfica tipo PKCE, permite inyección de tokens y <strong>no emite <code>refresh_token</code></strong>. <strong>Ruta de migración obligatoria:</strong> reemplaza <code>response_type=token</code> por <strong>Authorization Code + PKCE (`S256`)</strong> (laboratorio del puerto <code>3002</code>).',

  roles: [
    { role: 'Resource Owner', description: 'Usuario en navegador cuyo access_token queda visible en la barra de direcciones tras el consentimiento.' },
    { role: 'Client (SPA legada)', description: 'App JS que lee window.location.hash directamente; cualquier XSS o librería comprometida puede robar el token.' },
    { role: 'Authorization Server (:8000)', description: 'Entrega el access_token directamente en el header Location del 302 (#access_token=...) sin pasar por POST /token.' },
    { role: 'Resource Server (:8001)', description: 'No tiene forma de distinguir si el Bearer token fue obtenido legítimamente o robado del historial/fragmento.' },
  ],

  transportMatrix: [
    { param: 'response_type=token', location: 'Query string (GET /authorize)', sensitive: false, note: 'Señal inequívoca de flujo Implicit heredado. OAuth 2.1 prohíbe este valor.' },
    { param: 'access_token', location: 'URL Fragment (#access_token=...)', sensitive: true, note: 'RIESGO CRÍTICO: visible en barra de direcciones, historial del navegador, extensiones, Referer en ciertos navegadores y scripts JS.' },
    { param: 'refresh_token', location: 'NO EMITIDO', sensitive: false, note: 'Prohibido en RFC 6749 §4.2.2 por el altísimo riesgo de exposición en el front-channel.' },
    { param: 'POST /token', location: 'OMITIDO', sensitive: false, note: 'No hay intercambio back-channel ni verificación PKCE del cliente.' },
  ],

  diagramActors: [
    { id: 'user', label: 'Navegador / Historial', sub: 'Front-channel expuesto', color: '#ef4444' },
    { id: 'client', label: 'SPA Legada', sub: 'JS lee window.location.hash', color: '#f59e0b' },
    { id: 'as', label: 'Authorization Server', sub: ':8000 (/authorize)', color: '#22c55e' },
    { id: 'rs', label: 'Resource Server', sub: ':8001 (/api/*)', color: '#38bdf8' },
  ],

  diagramSteps: [
    {
      from: 'client',
      to: 'as',
      label: 'GET /authorize?response_type=token&client_id=...&state=...',
      channel: 'Front-channel (Sin PKCE)',
      tokenEvent: 'No hay code_challenge ni prueba criptográfica',
      detail: 'La SPA redirige al usuario pidiendo response_type=token directamente.',
    },
    {
      from: 'as',
      to: 'user',
      label: '302 Found → Location: redirect_uri#access_token=<JWT>&expires_in=...',
      channel: 'Front-channel URL FRAGMENT (#)',
      tokenEvent: 'PELIGRO: access_token nace EXPUESTO en la URL (sin refresh_token)',
      danger: true,
      detail: 'El AS coloca el access_token en claro dentro del fragmento # de la URL. Queda registrado en el historial del navegador y accesible a scripts de terceros.',
    },
    {
      from: 'user',
      to: 'client',
      label: 'JavaScript lee window.location.hash para extraer access_token',
      channel: 'DOM / JavaScript (superficie XSS)',
      tokenEvent: 'Cualquier XSS o extensión puede exfiltrar el token',
      danger: true,
      detail: 'El código del navegador parsea el fragmento # y suele guardar el token en memoria/storage, ampliando la superficie de ataque.',
    },
    {
      from: 'client',
      to: 'rs',
      label: 'GET /api/profile (Authorization: Bearer <access_token>)',
      channel: 'HTTP Header',
      tokenEvent: 'Sin refresh_token: cuando expire (401), falla la sesión',
      detail: 'El Resource Server acepta el token hasta que expire. Al expirar, no hay refresh_token y la app debe re-redirigir al usuario.',
    },
  ],

  experiments: [
    {
      tag: 'Exposición en URL',
      title: 'Observar el JWT completo en 302 Location y barra de direcciones',
      steps: 'Activa Mock Mode, abre /authorize?response_type=token, aprueba y revisa la URL del callback y DevTools → Network.',
      expected: 'Verás #access_token=eyJ... completo en la URL y en el header Location del 302 (lo que NUNCA ocurre en PKCE).',
    },
    {
      tag: 'XSS / JS Access',
      title: 'Simular lectura del token por un script en la página',
      steps: 'Una vez capturado el token, pulsa "Experimento: leer token desde window.location / JS".',
      expected: 'Demuestra que cualquier script inyectado accede al access_token en texto plano.',
    },
    {
      tag: 'Sin Refresh Token',
      title: 'Comprobar que no existe refresh_token tras 401',
      steps: 'Simula expiración (401) e intenta pulsar "POST /token (refresh_token)".',
      expected: 'No hay refresh_token; la única salida segura es migrar al flujo Authorization Code + PKCE (puerto 3002).',
    },
  ],

  devtools: {
    tabs: [
      '<strong>Network (Preserve log):</strong> Selecciona la respuesta <code>302 Found</code> de <code>/authorize/decision</code> y mira el header <code>Location</code>: ¡contiene el <code>access_token</code> completo tras <code>#</code>!',
      '<strong>Console:</strong> Escribe <code>window.location.hash</code> en la página de callback para comprobar lo trivial que es extraer el token desde JS.',
      '<strong>Application / Historial del navegador (Ctrl+H):</strong> Observa cómo la URL con fragmento puede quedar persistida en historial y logs de extensiones.',
    ],
    checks: [
      'Identifica el antipatrón: <code>response_type=token</code> en <code>GET /authorize</code>.',
      'Header <code>X-OAuth-Warning</code> (en Mock) advirtiendo que Implicit está deprecado en OAuth 2.1 / RFC 9700.',
      'Ausencia total de petición <code>POST /token</code> y ausencia de <code>refresh_token</code>.',
    ],
    neverSee: [
      '<strong>EN PRODUCCIÓN NUNCA DEBERÍAS VER</strong> <code>#access_token=...</code> en la URL ni <code>response_type=token</code> en aplicaciones nuevas.',
      '<strong>NUNCA</strong> confíes en Implicit para proteger cuentas de usuario: migra a <code>Authorization Code + PKCE (S256)</code> (puerto 3002).',
      '<strong>NUNCA</strong> emitas <code>refresh_token</code> en el fragmento URL.',
    ],
  },

  postmanBlocks: [
    {
      title: 'URL de demostración del antipatrón Implicit (abrir en Chrome con DevTools)',
      description: 'Solo para auditoría educativa. Observa el #access_token en la redirección 302.',
      code: `http://localhost:3005/mock/as/authorize?response_type=token&client_id=cli_1e8abd8695bcaafb&redirect_uri=http%3A%2F%2Flocalhost%3A3005%2Fcallback&scope=profile%3Aread%20products%3Aread&state=demo_implicit_123`,
    },
    {
      title: 'Checklist de Migración: Implicit → Authorization Code + PKCE (S256)',
      description: 'Cambios exactos requeridos para eliminar Implicit en una SPA.',
      code: `ANTES (Implicit - Deprecado):
  GET /authorize?response_type=token&client_id=...&redirect_uri=...
  → Recibe #access_token=... directo en la URL (EXPUESTO, sin refresh_token)

DESPUÉS (Authorization Code + PKCE S256 - OAuth 2.1):
  1. Generar code_verifier y code_challenge = BASE64URL(SHA-256(code_verifier))
  2. GET /authorize?response_type=code&code_challenge=...&code_challenge_method=S256&state=...
  3. Recibe ?code=... (un solo uso, inútil sin code_verifier)
  4. POST /token con grant_type=authorization_code + code + code_verifier
  5. Recibe access_token (+ refresh_token rotado) en JSON con Cache-Control: no-store`,
    },
  ],
};
