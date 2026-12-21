'use strict';

module.exports = {
  id: 'auth-code',
  title: 'Authorization Code (Cliente Confidencial)',
  subtitle: 'Intercambio en back-channel desde un backend seguro con state anti-CSRF y validación exacta de redirect_uri.',
  rfc: 'RFC 6749 §4.1 · RFC 9700 (OAuth 2.1 añade PKCE)',
  statusBadge: 'VIGENTE (añadir PKCE en OAuth 2.1)',
  statusType: 'standard',
  grantTypeLabel: 'grant_type=authorization_code',
  practiceMode: 'auth_code',
  usesBrowserRedirect: true,
  needsConfidentialSecretInMock: true,

  analogyHtml:
    'Es como el <strong>valet parking de un hotel</strong>: tú (Resource Owner) autorizas en recepción (Authorization Server) que el hotel entregue un <strong>boleto temporal de un solo uso</strong> (<code>authorization_code</code>) al conserje (tu Backend / Client). El conserje va por la puerta trasera (<em>back-channel</em>), presenta el boleto junto con su <strong>credencial de empleado</strong> (<code>client_secret</code>) y recibe la llave limitada (<code>access_token</code>) sin que la llave jamás pase por el lobby público (el navegador).',

  statusRationaleHtml:
    '<strong>¿Por qué sigue vigente y qué exige OAuth 2.1?</strong> Separar el front-channel (navegador con <code>code</code> temporal) del back-channel (servidor-a-servidor para recibir el <code>access_token</code>) evita exponer tokens en el navegador. Sin embargo, <strong>RFC 9700 / OAuth 2.1</strong> exige agregar además <strong>PKCE</strong> incluso en clientes confidenciales para bloquear ataques de inyección de código.',

  roles: [
    { role: 'Resource Owner', description: 'Usuario autenticado en el navegador que concede los permisos solicitados.' },
    { role: 'Client Confidencial (Backend)', description: 'Servidor web capaz de custodiar client_secret en secreto y ejecutar POST /token fuera del navegador.' },
    { role: 'Authorization Server (:8000)', description: 'Valida redirect_uri exactamente, emite authorization_code de un solo uso y autentica al cliente en /token.' },
    { role: 'Resource Server (:8001)', description: 'Protege /api/profile y /api/products verificando el Bearer token enviado desde el backend.' },
  ],

  transportMatrix: [
    { param: 'response_type=code + client_id + redirect_uri + scope', location: 'Query string (GET /authorize)', sensitive: false, note: 'redirect_uri debe coincidir exactamente con la lista registrada en el AS (sin wildcards).' },
    { param: 'state', location: 'Query string (ida y vuelta)', sensitive: false, note: 'Obligatorio contra CSRF: el cliente lo ata a la sesión del navegador y rechaza cualquier callback distinto.' },
    { param: 'authorization_code', location: '302 Location Query (?code=...)', sensitive: true, note: 'Efímero (segundos/minutos) y estrictamente de un solo uso.' },
    { param: 'client_secret', location: 'Back-channel POST /token (Header Basic o Body)', sensitive: true, note: 'Solo existe en el backend. NUNCA debe enviarse al navegador ni incluirse en JS frontend.' },
    { param: 'access_token + refresh_token', location: 'Back-channel JSON Response', sensitive: true, note: 'Recibidos directamente servidor-a-servidor con Cache-Control: no-store.' },
  ],

  diagramActors: [
    { id: 'user', label: 'Resource Owner', sub: 'Navegador (Front-channel)', color: '#a855f7' },
    { id: 'client', label: 'Client Backend', sub: 'Servidor Confidencial', color: '#38bdf8' },
    { id: 'as', label: 'Authorization Server', sub: ':8000 (/authorize, /token)', color: '#22c55e' },
    { id: 'rs', label: 'Resource Server', sub: ':8001 (/api/*)', color: '#f59e0b' },
  ],

  diagramSteps: [
    {
      from: 'client',
      to: 'user',
      label: 'Generar state anti-CSRF y redirigir a GET /authorize',
      channel: 'Front-channel (302 / Link)',
      tokenEvent: 'Nace state ligado a la sesión del usuario',
      detail: 'El backend genera un state impredecible, lo guarda en la sesión del usuario y redirige al navegador hacia /authorize?response_type=code&redirect_uri=...&state=...',
    },
    {
      from: 'user',
      to: 'as',
      label: 'Login del usuario y consentimiento de scopes',
      channel: 'Front-channel (Navegador ↔ AS)',
      tokenEvent: 'El cliente NUNCA ve la contraseña del usuario',
      detail: 'El usuario se autentica únicamente frente al Authorization Server y revisa los permisos profile:read y products:read.',
    },
    {
      from: 'as',
      to: 'user',
      label: '302 Found → Location: redirect_uri?code=...&state=...',
      channel: 'Front-channel (HTTP 302)',
      tokenEvent: 'Nace authorization_code (single-use)',
      detail: 'El navegador sigue la redirección hacia el callback del cliente. El cliente valida que state coincida exactamente con la sesión.',
    },
    {
      from: 'client',
      to: 'as',
      label: 'POST /token (code + redirect_uri + Basic/client_secret)',
      channel: 'Back-channel (Servidor → Servidor)',
      tokenEvent: 'Muere authorization_code · Nacen access_token + refresh_token',
      detail: 'El backend intercambia el code autenticándose con client_secret (preferiblemente Authorization: Basic). El navegador nunca toca los tokens.',
    },
    {
      from: 'client',
      to: 'rs',
      label: 'GET /api/profile y /api/products (Authorization: Bearer)',
      channel: 'Back-channel HTTP Header',
      tokenEvent: 'Consumo seguro del Resource Server',
      detail: 'El backend presenta el access_token en el header Authorization: Bearer y obtiene los datos protegidos.',
    },
  ],

  experiments: [
    {
      tag: 'Anti-CSRF (state)',
      title: 'Simular discrepancia de state en callback',
      steps: 'Modifica el campo "state recibido en callback" antes de intercambiar el código.',
      expected: 'El cliente debe detectar la alerta CSRF y abortar el intercambio para evitar ataque de fijación de cuenta.',
    },
    {
      tag: 'Strict Redirect URI',
      title: 'Alterar redirect_uri en /authorize o en POST /token',
      steps: 'Usa "Experimento: alterar redirect_uri en /token" o prueba abrir /authorize con una URL no registrada.',
      expected: 'HTTP 400 invalid_request / invalid_grant. Evita robo de códigos vía Open Redirect.',
    },
    {
      tag: 'Single-Use Replay',
      title: 'Reutilizar un authorization_code',
      steps: 'Ejecuta POST /token dos veces con el mismo authorization_code.',
      expected: 'La segunda llamada falla con 400 invalid_grant y en Mock Mode revoca los tokens ya emitidos.',
    },
    {
      tag: 'Client Auth',
      title: 'Comparar Authorization: Basic vs client_secret en body',
      steps: 'Alterna el botón "Usar Basic Auth en /token" y observa el cambio en el Inspector HTTP.',
      expected: 'Ambas formas funcionan en servidores compatibles, pero RFC 6749 §2.3.1 prefiere Authorization: Basic.',
    },
  ],

  devtools: {
    tabs: [
      '<strong>Network (Preserve log):</strong> Observa que el navegador <em>solo</em> participa en <code>GET /authorize</code> y la redirección <code>302 Found</code> al callback.',
      '<strong>Filtros:</strong> Filtra por <code>authorize</code> y <code>callback</code>; en una arquitectura backend real, <code>POST /token</code> ni siquiera aparece en el navegador.',
      '<strong>Application → Cookies:</strong> Verifica que la cookie de sesión del cliente que respalda <code>state</code> tenga atributos <code>HttpOnly</code>, <code>SameSite=Lax</code> y <code>Secure</code> (en HTTPS).',
    ],
    checks: [
      '<code>GET /authorize</code> contiene <code>response_type=code</code>, <code>redirect_uri</code> exacta y <code>state</code> de alta entropía.',
      'Redirección <code>302 Found</code> con header <code>Location: ...?code=...&state=...</code>.',
      'En el back-channel <code>POST /token</code> (inspeccionado vía Postman o el Inspector del lab): <code>200 OK</code> + <code>Cache-Control: no-store</code>.',
    ],
    neverSee: [
      '<strong>NUNCA</strong> debe aparecer <code>client_secret</code> en Requests del navegador, código fuente JS ni query params.',
      '<strong>NUNCA</strong> debe aparecer <code>access_token</code> o <code>refresh_token</code> en la URL ni en el <code>302 Location</code>.',
      '<strong>NUNCA</strong> aceptes callbacks donde <code>state</code> esté ausente o no coincida.',
    ],
  },

  postmanBlocks: [
    {
      title: 'Pre-request Script (Postman) — Generar state anti-CSRF',
      description: 'Guarda un state aleatorio antes de armar la URL /authorize.',
      code: `const state = CryptoJS.lib.WordArray.random(16).toString(CryptoJS.enc.Hex);
pm.environment.set('state', state);
console.log('state anti-CSRF:', state);`,
    },
    {
      title: 'POST /token — Intercambio en Back-channel (curl con Basic Auth)',
      description: 'Usa las credenciales del cliente confidencial en header Basic (o sin secreto si pruebas con el cliente público Grupo 5).',
      code: `curl -i -X POST "http://172.29.81.80:8000/token" \\
  -u "cli_1e8abd8695bcaafb:<CLIENT_SECRET>" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  --data-urlencode "grant_type=authorization_code" \\
  --data-urlencode "code=<AUTH_CODE>" \\
  --data-urlencode "redirect_uri=https://www.tryhackme.com"`,
    },
    {
      title: 'Post-response Script (Postman) — Guardar tokens y auditar Cache-Control',
      description: 'Valida la respuesta del intercambio y persiste los tokens en el Environment.',
      code: `pm.test('HTTP 200 OK', () => pm.response.to.have.status(200));
pm.test('Cache-Control: no-store', () => {
  pm.expect((pm.response.headers.get('Cache-Control') || '').toLowerCase()).to.include('no-store');
});
const d = pm.response.json();
pm.environment.set('access_token', d.access_token || '');
if (d.refresh_token) pm.environment.set('refresh_token', d.refresh_token);`,
    },
  ],
};
