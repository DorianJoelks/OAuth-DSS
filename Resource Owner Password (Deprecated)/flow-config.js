'use strict';

module.exports = {
  id: 'ropc-deprecated',
  title: 'Resource Owner Password Credentials — ROPC (DEPRECADO)',
  subtitle: 'Antipatrón (grant_type=password) eliminado en OAuth 2.1 por entregar la contraseña del usuario directamente al cliente.',
  rfc: 'RFC 6749 §4.3 (Obsoleto) · RFC 9700 §2.4 · Eliminado en OAuth 2.1',
  statusBadge: 'ELIMINADO EN OAuth 2.1 · ANTIPATRÓN',
  statusType: 'deprecated',
  grantTypeLabel: 'grant_type=password',
  practiceMode: 'ropc',
  usesBrowserRedirect: false,
  needsConfidentialSecretInMock: false,

  analogyHtml:
    'OAuth 2.0 fue inventado precisamente para que <strong>nunca tengas que darle tu contraseña bancaria a una aplicación de terceros</strong>. ROPC hace exactamente lo contrario: es como entregarle tu <strong>tarjeta de débito y tu PIN escrito en un papel</strong> a un mensajero para que él mismo vaya al cajero y saque un recibo por ti. Aunque prometan "no guardar tu PIN", el mensajero ya lo vio, puede loguearlo accidentalmente y además no funciona si el banco exige huella o MFA.',

  statusRationaleHtml:
    '<strong>¿Por qué OAuth 2.1 y RFC 9700 eliminan ROPC?</strong> (1) Destruye el principio de delegación de OAuth al exponer las credenciales primarias del usuario al cliente; (2) entrena a los usuarios a escribir su contraseña en cualquier app (facilitando phishing); (3) <strong>rompe MFA, Passkeys/WebAuthn, SSO federado y políticas de riesgo</strong>; (4) aumenta drásticamente la superficie de ataque: un compromiso del cliente expone contraseñas maestras. <strong>Reemplazo correcto:</strong> <code>Authorization Code + PKCE</code> (con usuario) o <code>Client Credentials</code> (sin usuario).',

  roles: [
    { role: 'Resource Owner', description: 'Entrega directamente su username y password al formulario de la aplicación cliente (antipatrón).' },
    { role: 'Client (Antipatrón)', description: 'Tiene acceso directo a la contraseña en texto plano en memoria/red y la reenvía en POST /token.' },
    { role: 'Authorization Server (:8000)', description: 'Recibe grant_type=password + username + password y emite tokens (en Mock añade header Deprecation: true).' },
    { role: 'Resource Server (:8001)', description: 'Recibe el Bearer token emitido, sin garantías de MFA ni consentimiento interactivo.' },
  ],

  transportMatrix: [
    { param: 'grant_type=password', location: 'POST /token Body (x-www-form-urlencoded)', sensitive: false, note: 'Eliminado en OAuth 2.1. Solo existió como puente de migración en 2012.' },
    { param: 'username + password', location: 'POST /token Body en texto plano', sensitive: true, note: 'RIESGO CRÍTICO: el cliente ve la contraseña maestra; puede quedar en logs, APM, proxies o ser robada por XSS.' },
    { param: 'Deprecation / X-OAuth-Warning', location: 'Response Headers (en Mock)', sensitive: false, note: 'Señaliza en auditorías que el servidor aún expone un flujo obsoleto.' },
    { param: 'access_token + refresh_token', location: 'POST /token JSON Response', sensitive: true, note: 'Se emiten sin consentimiento real del usuario ni capacidad nativa de MFA/WebAuthn.' },
  ],

  diagramActors: [
    { id: 'user', label: 'Resource Owner', sub: 'Entrega contraseña al Cliente', color: '#ef4444' },
    { id: 'client', label: 'Client (Antipatrón)', sub: 'Ve password en texto plano', color: '#f59e0b' },
    { id: 'as', label: 'Authorization Server', sub: ':8000 (POST /token)', color: '#22c55e' },
    { id: 'rs', label: 'Resource Server', sub: ':8001 (/api/*)', color: '#38bdf8' },
  ],

  diagramSteps: [
    {
      from: 'user',
      to: 'client',
      label: 'Usuario escribe su username y password DENTRO del cliente',
      channel: 'Formulario propio del cliente (Sin redirección al AS)',
      tokenEvent: 'PELIGRO: el cliente captura la contraseña primaria',
      danger: true,
      detail: 'El usuario entrega sus credenciales directamente al cliente. No hay pantalla de consentimiento ni aislamiento de dominio en el AS.',
    },
    {
      from: 'client',
      to: 'as',
      label: 'POST /token (grant_type=password&username=...&password=...)',
      channel: 'POST Body (x-www-form-urlencoded)',
      tokenEvent: 'Contraseña reenviada por el cliente · Imposible MFA/Passkeys',
      danger: true,
      detail: 'El cliente reenvía las credenciales al endpoint /token. Si el cliente es vulnerado o tiene logging verboso, las contraseñas quedan expuestas.',
    },
    {
      from: 'as',
      to: 'client',
      label: '200 OK → { access_token, refresh_token } + Deprecation: true',
      channel: 'JSON Response',
      tokenEvent: 'Tokens emitidos sin consentimiento interactivo',
      detail: 'El AS valida usuario/clave y devuelve tokens. En servidores modernos OAuth 2.1 esta petición debe responder 400 unsupported_grant_type.',
    },
    {
      from: 'client',
      to: 'rs',
      label: 'GET /api/profile y /api/products (Authorization: Bearer)',
      channel: 'HTTP Header',
      tokenEvent: 'Acceso concedido con modelo de confianza degradado',
      detail: 'El Resource Server recibe el token, pero la arquitectura entera arrastra el riesgo de haber expuesto la contraseña al cliente.',
    },
  ],

  experiments: [
    {
      tag: 'Credential Exposure',
      title: 'Inspeccionar la contraseña viajando en el body del cliente',
      steps: 'En Mock Mode pulsa "Cargar usuario efímero del Mock" y luego "POST /token (grant_type=password)". Revisa el comando curl y el Inspector HTTP.',
      expected: 'Verás password=... en el cuerpo enviado por el cliente y los headers Deprecation: true y X-OAuth-Warning en la respuesta.',
    },
    {
      tag: 'OAuth 2.1 Hardening',
      title: 'Evaluar cómo debe responder un servidor OAuth 2.1',
      steps: 'Prueba contra el servidor del taller (si deshabilitó ROPC) o analiza el error estándar.',
      expected: 'Un Authorization Server conforme a OAuth 2.1 debe rechazar grant_type=password con HTTP 400 unsupported_grant_type.',
    },
    {
      tag: 'Arquitectura',
      title: 'Comparar ROPC vs. Authorization Code + PKCE y Client Credentials',
      steps: 'Responde: ¿qué flujo reemplaza a ROPC si hay usuario humano? ¿Y si es un script/backend sin usuario?',
      expected: 'Con usuario humano → Authorization Code + PKCE (puerto 3002). Sin usuario → Client Credentials (puerto 3003).',
    },
  ],

  devtools: {
    tabs: [
      '<strong>Network → Payload:</strong> Al ejecutar ROPC desde un navegador/SPA, observa el campo <code>password</code> viajando hacia el cliente o proxy en texto plano.',
      '<strong>Network → Response Headers:</strong> En Mock Mode verifica los headers <code>Deprecation: true</code> y <code>X-OAuth-Warning</code>.',
    ],
    checks: [
      'Identifica el hallazgo de auditoría: <code>grant_type=password</code> con <code>username</code> y <code>password</code> en <code>POST /token</code>.',
      'Comprueba que no existe ningún paso <code>GET /authorize</code>, ni pantalla de consentimiento, ni flujo de MFA/Passkeys.',
    ],
    neverSee: [
      '<strong>EN PRODUCCIÓN NUNCA IMPLEMENTES</strong> <code>grant_type=password</code>; fue eliminado oficialmente de OAuth 2.1.',
      '<strong>NUNCA</strong> recojas contraseñas de un Identity Provider en una app móvil/SPA propia en lugar de redirigir al Authorization Server (<code>Authorization Code + PKCE</code>).',
      '<strong>NUNCA</strong> hardcodees contraseñas de usuario en colecciones de Postman ni en repositorios Git.',
    ],
  },

  postmanBlocks: [
    {
      title: 'POST /token con grant_type=password (curl — solo demostración educativa en Mock)',
      description: 'Usa únicamente las credenciales efímeras mostradas en el banner de Mock Mode.',
      code: `curl -i -X POST "http://localhost:3006/mock/as/token" \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  --data-urlencode "grant_type=password" \\
  --data-urlencode "client_id=cli_1e8abd8695bcaafb" \\
  --data-urlencode "username=<EPHEMERAL_USERNAME>" \\
  --data-urlencode "password=<EPHEMERAL_PASSWORD>" \\
  --data-urlencode "scope=profile:read products:read"`,
    },
    {
      title: 'Guía de Remediación para OAuth 2.1 (Reemplazo de ROPC)',
      description: 'Matriz de decisión para eliminar ROPC en sistemas heredados.',
      code: `Caso 1: Aplicación con usuario humano (Web, SPA, Móvil, Desktop)
  → Migrar a: Authorization Code + PKCE (S256) [Puerto 3002]
  → Beneficios: soporta MFA, Passkeys/FIDO2, SSO y el cliente nunca ve la contraseña.

Caso 2: Dispositivo sin navegador (CLI, TV, IoT)
  → Migrar a: Device Authorization Grant (RFC 8628) [Puerto 3004]

Caso 3: Integración servicio-a-servicio / scripts automatizados sin usuario
  → Migrar a: Client Credentials [Puerto 3003]`,
    },
  ],
};
