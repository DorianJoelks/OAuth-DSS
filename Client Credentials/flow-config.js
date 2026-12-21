'use strict';

module.exports = {
  id: 'client-credentials',
  title: 'Client Credentials (Máquina a Máquina — M2M)',
  subtitle: 'Autenticación directa entre servicios backend, cron jobs o microservicios sin intervención de usuario humano.',
  rfc: 'RFC 6749 §4.4 · RFC 6750 · OAuth 2.1',
  statusBadge: 'VIGENTE · M2M ESTÁNDAR',
  statusType: 'recommended',
  grantTypeLabel: 'grant_type=client_credentials',
  practiceMode: 'client_credentials',
  usesBrowserRedirect: false,
  needsConfidentialSecretInMock: true,

  analogyHtml:
    'Piensa en un <strong>camión blindado de logística</strong> entrando a la bóveda de un banco de madrugada: no hay ningún cliente humano firmando un permiso. El propio vehículo (el microservicio / Client) presenta su <strong>identificación corporativa y código secreto</strong> (<code>client_id</code> + <code>client_secret</code> o certificado mTLS) directamente en la garita de seguridad (<code>POST /token</code>) y recibe un pase temporal (<code>access_token</code>) para recoger suministros en la bodega (Resource Server).',

  statusRationaleHtml:
    '<strong>¿Por qué normalmente NO emite <code>refresh_token</code>?</strong> Según <strong>RFC 6749 §4.4.3</strong>, un <code>refresh_token</code> <em>NO debe incluirse</em> en Client Credentials porque no existe ningún usuario humano al que ahorrarle iniciar sesión nuevamente. Cuando el <code>access_token</code> expira (<code>401</code>), el servicio simplemente vuelve a ejecutar <code>POST /token</code> con sus propias credenciales de cliente.',

  roles: [
    { role: 'Resource Owner', description: 'No participa ningún usuario humano; el cliente actúa en nombre propio (identidad de máquina/servicio).' },
    { role: 'Client Confidencial (Servicio)', description: 'Microservicio, daemon o pipeline CI/CD capaz de proteger client_secret (o mTLS / private_key_jwt) en un vault.' },
    { role: 'Authorization Server (:8000)', description: 'Autentica al cliente mediante Authorization: Basic o body y emite un access_token acotado por scope, sin refresh_token.' },
    { role: 'Resource Server (:8001)', description: 'Valida el Bearer token y autoriza solo los scopes de máquina permitidos.' },
  ],

  transportMatrix: [
    { param: 'Authorization: Basic base64(id:secret)', location: 'HTTP Request Header (POST /token)', sensitive: true, note: 'Método preferido (RFC 6749 §2.3.1). Evita mezclar credenciales en el body.' },
    { param: 'grant_type=client_credentials&scope=...', location: 'POST Body (x-www-form-urlencoded)', sensitive: false, note: 'Declara explícitamente el flujo M2M y los scopes mínimos necesarios.' },
    { param: 'access_token', location: 'POST /token JSON Response', sensitive: true, note: 'Token de vida corta con Cache-Control: no-store. Sin refresh_token.' },
    { param: 'Authorization: Bearer <token>', location: 'HTTP Header hacia :8001', sensitive: true, note: 'Presentado al Resource Server para acceder a endpoints protegidos.' },
  ],

  diagramActors: [
    { id: 'client', label: 'Client (Microservicio)', sub: 'Backend Confidencial', color: '#38bdf8' },
    { id: 'as', label: 'Authorization Server', sub: ':8000 (POST /token)', color: '#22c55e' },
    { id: 'rs', label: 'Resource Server', sub: ':8001 (/api/*)', color: '#f59e0b' },
  ],

  diagramSteps: [
    {
      from: 'client',
      to: 'as',
      label: 'POST /token (grant_type=client_credentials + Basic Auth)',
      channel: 'Back-channel (TLS Servidor ↔ Servidor)',
      tokenEvent: 'Autenticación directa del servicio',
      detail: 'El servicio envía Authorization: Basic base64(client_id:client_secret) y grant_type=client_credentials en el body. No hay /authorize ni redirección.',
    },
    {
      from: 'as',
      to: 'client',
      label: '200 OK → { access_token, token_type: Bearer, expires_in }',
      channel: 'Back-channel JSON (Cache-Control: no-store)',
      tokenEvent: 'Nace access_token · SIN refresh_token',
      detail: 'El AS verifica las credenciales y emite un access_token con sub de servicio. Por diseño (RFC 6749 §4.4.3), no incluye refresh_token.',
    },
    {
      from: 'client',
      to: 'rs',
      label: 'GET /api/products (Authorization: Bearer <token>)',
      channel: 'HTTP Header (RFC 6750)',
      tokenEvent: 'Consumo M2M validando firma y scopes',
      detail: 'El Resource Server valida el token y verifica que tenga el scope requerido antes de devolver los datos.',
    },
    {
      from: 'client',
      to: 'as',
      label: 'Tras 401 expirado → Re-autenticar con POST /token',
      channel: 'Back-channel (sin refresh_token)',
      tokenEvent: 'Muere token viejo · Se solicita uno nuevo directo',
      detail: 'Cuando el token expira, el servicio simplemente repite el Paso 1 con sus credenciales para obtener un nuevo access_token.',
    },
  ],

  experiments: [
    {
      tag: 'Auth Methods',
      title: 'Basic Auth vs. client_secret en body',
      steps: 'Ejecuta ambos botones en el Paso A y compara el header Authorization y el body en el Inspector HTTP.',
      expected: 'Ambos devuelven 200 OK en Mock, pero observa cómo Basic separa la autenticación del payload.',
    },
    {
      tag: 'Invalid Client',
      title: 'Enviar secreto incorrecto',
      steps: 'Pulsa "Experimento: secreto incorrecto (401)".',
      expected: 'HTTP 401 invalid_client con header WWW-Authenticate: Basic.',
    },
    {
      tag: 'No Refresh Token',
      title: 'Confirmar ausencia de refresh_token',
      steps: 'Inspecciona el JSON de respuesta y pulsa "POST /token (refresh_token)".',
      expected: 'No existe refresh_token. Al expirar el access_token, el cliente debe volver a pedir un token con client_credentials.',
    },
    {
      tag: 'Least Privilege',
      title: 'Solicitar token solo con scope profile:read y llamar /api/products',
      steps: 'Cambia Scopes a "profile:read", obtén token M2M y pulsa GET /api/products.',
      expected: 'HTTP 403 Forbidden (insufficient_scope) demostrando separación de permisos por microservicio.',
    },
  ],

  devtools: {
    tabs: [
      '<strong>Nota arquitectónica clave:</strong> En producción, Client Credentials <strong>JAMÁS</strong> debe ejecutarse desde el navegador; si ves <code>grant_type=client_credentials</code> en Chrome DevTools Network de una app real, es una vulnerabilidad crítica de exposición de <code>client_secret</code>.',
      '<strong>Network (en este lab educativo):</strong> Filtra por <code>proxy</code> o inspecciona las cabeceras en Postman Console para auditar <code>Authorization: Basic</code> y <code>Cache-Control: no-store</code>.',
    ],
    checks: [
      'Request <code>POST /token</code> con <code>Content-Type: application/x-www-form-urlencoded</code> y <code>grant_type=client_credentials</code>.',
      'Header <code>Authorization: Basic &lt;base64&gt;</code> presente cuando se usa autenticación Basic.',
      'Respuesta <code>200 OK</code> con <code>Cache-Control: no-store</code> y <strong>sin campo</strong> <code>refresh_token</code>.',
      'Credenciales inválidas responden <code>401 Unauthorized</code> con <code>error: invalid_client</code>.',
    ],
    neverSee: [
      '<strong>NUNCA</strong> ejecutes Client Credentials en una SPA, app móvil o código cliente accesible al usuario final.',
      '<strong>NUNCA</strong> envíes <code>client_secret</code> en query strings (<code>?client_secret=...</code>) porque queda grabado en logs de proxies/load balancers.',
      '<strong>NUNCA</strong> almacenes el <code>client_secret</code> en el repositorio Git; usa gestores de secretos, variables de entorno o autenticación asimétrica (<code>private_key_jwt</code> / mTLS).',
    ],
  },

  postmanBlocks: [
    {
      title: 'POST /token — Client Credentials con Authorization: Basic (curl)',
      description: 'Forma recomendada por RFC 6749 §2.3.1. Sustituye <CLIENT_SECRET> (en Mock Mode usa el secreto efímero del banner).',
      code: `curl -i -X POST "http://172.29.81.80:8000/token" \\
  -u "cli_1e8abd8695bcaafb:<CLIENT_SECRET>" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  --data-urlencode "grant_type=client_credentials" \\
  --data-urlencode "scope=profile:read products:read"`,
    },
    {
      title: 'Post-response / Tests Script (Postman) — Validar ausencia de refresh_token y guardar access_token',
      description: 'Verifica el cumplimiento de RFC 6749 §4.4.3.',
      code: `pm.test('HTTP 200 Token M2M emitido', () => pm.response.to.have.status(200));
const d = pm.response.json();
pm.test('No incluye refresh_token (RFC 6749 §4.4.3)', () => {
  pm.expect(d.refresh_token).to.be.undefined;
});
pm.environment.set('access_token', d.access_token || '');`,
    },
  ],
};
