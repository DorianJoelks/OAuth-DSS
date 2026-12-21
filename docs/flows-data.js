(function (global) {
  'use strict';

  const FLOWS = [
    {
      id: 'auth-code-pkce',
      port: 3002,
      folder: 'Authorization Code + PKCE',
      title: 'Authorization Code + PKCE (S256)',
      shortDesc: 'Estándar moderno obligatorio en OAuth 2.1 para clientes públicos (SPA, móvil, CLI) y recomendado para todos.',
      rfc: 'RFC 7636 · RFC 6749 · OAuth 2.1 / RFC 9700',
      statusBadge: 'RECOMENDADO (OAuth 2.1)',
      statusType: 'recommended',
      grantTypeLabel: 'authorization_code + PKCE S256',
      practiceMode: 'pkce',
      usesBrowserRedirect: true,
      needsConfidentialSecretInMock: false,
      keyTakeaway: 'code_challenge = BASE64URL(SHA-256(code_verifier)) sin "=". El verifier NUNCA toca la URL.',
      analogyHtml:
        'Dejas tu abrigo en un guardarropa sin llave permanente: inventas una <strong>clave efímera</strong> (<code>code_verifier</code>), entregas solo su <strong>huella irreversible</strong> (<code>code_challenge = SHA-256</code>) y recibes un ticket temporal (<code>authorization_code</code>). Aunque alguien robe el ticket, sin la clave original no puede obtener el <code>access_token</code>.',
      statusRationaleHtml:
        '<strong>Vigente y obligatorio en OAuth 2.1:</strong> Los clientes públicos (como <code>cli_1e8abd8695bcaafb</code> / Grupo 5) no pueden ocultar un <code>client_secret</code>. PKCE vincula criptográficamente <code>/authorize</code> con <code>POST /token</code> mitigando secuestro e inyección de código.',
      roles: [
        { role: 'Resource Owner', description: 'Usuario humano que se autentica en el AS y aprueba profile:read y products:read.' },
        { role: 'Client Público (Grupo 5)', description: 'Identificado con cli_1e8abd8695bcaafb sin client_secret. Genera verifier/challenge en local.' },
        { role: 'Authorization Server (:8000)', description: 'Guarda code_challenge, emite code de un solo uso y valida SHA-256(code_verifier) en /token.' },
        { role: 'Resource Server (:8001)', description: 'Valida Authorization: Bearer, firma, exp y scopes antes de servir /api/profile y /api/products.' },
      ],
      transportMatrix: [
        { param: 'code_challenge + code_challenge_method=S256', location: 'Query string (GET /authorize)', sensitive: false, note: 'Hash Base64URL sin "=". Puede viajar en el navegador.' },
        { param: 'state', location: 'Query string (ida y vuelta)', sensitive: false, note: 'Anti-CSRF / Login Fixation. El cliente verifica coincidencia exacta.' },
        { param: 'authorization_code', location: '302 Location (?code=...)', sensitive: true, note: 'Corto plazo y de un solo uso (single-use).' },
        { param: 'code_verifier', location: 'POST /token Body (x-www-form-urlencoded)', sensitive: true, note: '43–128 chars. JAMÁS debe aparecer en URL ni historial.' },
        { param: 'access_token + refresh_token', location: 'POST /token JSON (Cache-Control: no-store)', sensitive: true, note: 'Rotación de refresh_token y detección de reuso.' },
      ],
      diagramActors: [
        { id: 'user', label: 'Resource Owner', sub: 'Navegador', color: '#a855f7' },
        { id: 'client', label: 'Client (Grupo 5)', sub: 'Público + PKCE S256', color: '#38bdf8' },
        { id: 'as', label: 'Authorization Server', sub: ':8000', color: '#22c55e' },
        { id: 'rs', label: 'Resource Server', sub: ':8001', color: '#f59e0b' },
      ],
      diagramSteps: [
        { from: 'client', to: 'client', label: 'Generar code_verifier + SHA-256 S256 + state', channel: 'Local (Web Crypto)', tokenEvent: 'Nace code_verifier + code_challenge', detail: '32 bytes aleatorios Base64URL (43 chars) y su digest SHA-256 Base64URL sin "=". ' },
        { from: 'user', to: 'as', label: 'GET /authorize?response_type=code&code_challenge=...&S256', channel: 'Front-channel Query', tokenEvent: 'Viaja code_challenge (NO verifier)', detail: 'El usuario hace login y aprueba los scopes solicitados.' },
        { from: 'as', to: 'user', label: '302 Found → Location: redirect_uri?code=...&state=...', channel: 'HTTP 302', tokenEvent: 'Nace authorization_code (single-use)', detail: 'El navegador recibe solo el código efímero y el state anti-CSRF.' },
        { from: 'client', to: 'as', label: 'POST /token (code + code_verifier + redirect_uri)', channel: 'Back-channel Body', tokenEvent: 'Muere code · Nacen access_token + refresh_token', detail: 'El AS verifica SHA-256(code_verifier) == code_challenge y emite tokens con Cache-Control: no-store.' },
        { from: 'client', to: 'rs', label: 'GET /api/profile y /api/products (Authorization: Bearer)', channel: 'HTTP Header', tokenEvent: 'Valida firma, exp (401) y scopes (403)', detail: 'Acceso protegido al Resource Server conforme a RFC 6750.' },
        { from: 'client', to: 'as', label: 'POST /token (grant_type=refresh_token)', channel: 'Back-channel', tokenEvent: 'Rotación: muere refresh viejo · nace par nuevo', detail: 'Tras un 401 por expiración, el refresh_token rota. Reusar el anterior revoca la familia.' },
      ],
      experiments: [
        { tag: 'PKCE Integrity', title: 'Corromper code_verifier', steps: 'Envía un code_verifier alterado en POST /token.', expected: 'HTTP 400 invalid_grant.' },
        { tag: 'Replay', title: 'Reusar authorization_code', steps: 'Vuelve a canjear el mismo code una segunda vez.', expected: 'HTTP 400 invalid_grant + revocación de tokens previos.' },
        { tag: 'Redirect', title: 'Alterar redirect_uri en /token', steps: 'Envía una redirect_uri distinta a la de /authorize.', expected: 'HTTP 400 invalid_grant.' },
        { tag: 'Scopes & 401', title: '403 sin products:read + 401 + reuso refresh', steps: 'Pide solo profile:read y llama /api/products; luego simula 401, rota y reusa el refresh anterior.', expected: '403 insufficient_scope, 401 expirado y revocación de familia al reusar.' },
      ],
      devtools: {
        tabs: [
          '<strong>Network:</strong> Activa <code>Preserve log</code> y <code>Disable cache</code> antes de abrir <code>/authorize</code>.',
          '<strong>Filtros:</strong> <code>authorize</code>, <code>token</code>, <code>callback</code>, <code>api/</code>.',
          '<strong>Application / Console:</strong> Audita que ningún secreto o token quede expuesto en logs o storage inseguro.',
        ],
        checks: [
          '<code>GET /authorize</code> lleva <code>code_challenge</code> y <code>code_challenge_method=S256</code>.',
          '<code>302 Found</code> devuelve <code>Location: ...?code=...&state=...</code>.',
          '<code>POST /token</code> responde <code>200 OK</code> con <code>Cache-Control: no-store</code>.',
          '<code>/api/profile</code> usa <code>Authorization: Bearer</code>; si expira devuelve <code>401</code> + <code>WWW-Authenticate</code>.',
        ],
        neverSee: [
          '<strong>NUNCA</strong> <code>code_verifier</code> en la URL o query string.',
          '<strong>NUNCA</strong> <code>access_token</code> o <code>refresh_token</code> en barra de direcciones (<code>?</code> ni <code>#</code>).',
          '<strong>NUNCA</strong> <code>client_secret</code> en un cliente público.',
        ],
      },
    },
    {
      id: 'auth-code',
      port: 3001,
      folder: 'Authorization Code',
      title: 'Authorization Code (Cliente Confidencial)',
      shortDesc: 'Intercambio servidor-a-servidor (back-channel) con client_secret, state anti-CSRF y validación exacta de redirect_uri.',
      rfc: 'RFC 6749 §4.1 · RFC 9700',
      statusBadge: 'VIGENTE (+ PKCE en 2.1)',
      statusType: 'standard',
      grantTypeLabel: 'grant_type=authorization_code',
      practiceMode: 'auth_code',
      usesBrowserRedirect: true,
      needsConfidentialSecretInMock: true,
      keyTakeaway: 'El navegador solo ve ?code=. El intercambio con client_secret ocurre exclusivamente en el backend.',
      analogyHtml:
        'Como el <strong>valet parking de un hotel</strong>: tú autorizas en recepción que den un boleto de un solo uso (<code>authorization_code</code>) al conserje (tu Backend). El conserje entra por puerta privada (<em>back-channel</em>), enseña su credencial de empleado (<code>client_secret</code>) y obtiene la llave (<code>access_token</code>) sin pasarla por el lobby (navegador).',
      statusRationaleHtml:
        '<strong>Vigente para apps web con backend:</strong> separa front-channel y back-channel. En OAuth 2.1 / RFC 9700 se exige añadir además <strong>PKCE</strong> incluso en clientes confidenciales.',
      roles: [
        { role: 'Resource Owner', description: 'Usuario que aprueba permisos en el navegador.' },
        { role: 'Client Confidencial', description: 'Servidor backend capaz de custodiar client_secret.' },
        { role: 'Authorization Server (:8000)', description: 'Valida redirect_uri exactamente y autentica al cliente en POST /token.' },
        { role: 'Resource Server (:8001)', description: 'Atiende /api/profile y /api/products verificando el Bearer token.' },
      ],
      transportMatrix: [
        { param: 'response_type=code + state + redirect_uri', location: 'Query string (GET /authorize)', sensitive: false, note: 'state previene CSRF; redirect_uri exige coincidencia exacta.' },
        { param: 'authorization_code', location: '302 Location (?code=...)', sensitive: true, note: 'Un solo uso y vida corta.' },
        { param: 'client_secret', location: 'Back-channel Header Basic o POST Body', sensitive: true, note: 'Solo backend. Jamás en JS frontend ni URL.' },
        { param: 'access_token + refresh_token', location: 'Back-channel JSON Response', sensitive: true, note: 'Nunca transitan por el navegador.' },
      ],
      diagramActors: [
        { id: 'user', label: 'Resource Owner', sub: 'Navegador', color: '#a855f7' },
        { id: 'client', label: 'Client Backend', sub: 'Confidencial', color: '#38bdf8' },
        { id: 'as', label: 'Authorization Server', sub: ':8000', color: '#22c55e' },
        { id: 'rs', label: 'Resource Server', sub: ':8001', color: '#f59e0b' },
      ],
      diagramSteps: [
        { from: 'client', to: 'user', label: 'Generar state anti-CSRF y redirigir a /authorize', channel: 'Front-channel', tokenEvent: 'Nace state ligado a sesión', detail: 'Evita CSRF / Login Fixation en el callback.' },
        { from: 'user', to: 'as', label: 'Login y consentimiento del usuario', channel: 'Front-channel', tokenEvent: 'El cliente nunca ve la contraseña', detail: 'Aprobación interactiva de scopes.' },
        { from: 'as', to: 'user', label: '302 Found → Location: redirect_uri?code=...&state=...', channel: 'HTTP 302', tokenEvent: 'Nace authorization_code', detail: 'El cliente compara state devuelto vs sesión.' },
        { from: 'client', to: 'as', label: 'POST /token (code + redirect_uri + Basic/client_secret)', channel: 'Back-channel', tokenEvent: 'Muere code · Nacen tokens', detail: 'Intercambio privado servidor-a-servidor.' },
        { from: 'client', to: 'rs', label: 'GET /api/profile y /api/products (Bearer)', channel: 'Back-channel Header', tokenEvent: 'Consumo seguro', detail: 'Presentación del Bearer token al RS.' },
      ],
      experiments: [
        { tag: 'CSRF', title: 'Alterar state devuelto', steps: 'Cambia un carácter en "state recibido" antes de canjear.', expected: 'Alerta CSRF y bloqueo del intercambio.' },
        { tag: 'Redirect', title: 'Manipular redirect_uri en /token', steps: 'Pulsa "alterar redirect_uri en /token".', expected: 'HTTP 400 invalid_grant.' },
        { tag: 'Basic vs Body', title: 'Alternar Basic Auth vs Body', steps: 'Prueba ambos métodos de autenticación de cliente.', expected: 'RFC 6749 §2.3.1 prefiere Authorization: Basic.' },
      ],
      devtools: {
        tabs: [
          '<strong>Network (Preserve log):</strong> El navegador solo ve <code>/authorize</code> y el <code>302</code> hacia el callback.',
          '<strong>Application → Cookies:</strong> Verifica atributos <code>HttpOnly</code>, <code>SameSite=Lax</code> y <code>Secure</code> en la sesión.',
        ],
        checks: [
          '<code>GET /authorize</code> incluye <code>response_type=code</code> y <code>state</code>.',
          '<code>302 Found</code> contiene solo <code>?code=...&state=...</code>.',
          '<code>POST /token</code> en back-channel devuelve <code>Cache-Control: no-store</code>.',
        ],
        neverSee: [
          '<strong>NUNCA</strong> <code>client_secret</code> en peticiones del navegador.',
          '<strong>NUNCA</strong> tokens en la URL ni en <code>302 Location</code>.',
        ],
      },
    },
    {
      id: 'client-credentials',
      port: 3003,
      folder: 'Client Credentials',
      title: 'Client Credentials (Máquina a Máquina)',
      shortDesc: 'Autenticación directa servicio-a-servicio sin usuario humano mediante Basic Auth o body; no emite refresh_token.',
      rfc: 'RFC 6749 §4.4 · OAuth 2.1',
      statusBadge: 'VIGENTE · M2M',
      statusType: 'recommended',
      grantTypeLabel: 'grant_type=client_credentials',
      practiceMode: 'client_credentials',
      usesBrowserRedirect: false,
      needsConfidentialSecretInMock: true,
      keyTakeaway: 'Sin usuario ni /authorize. RFC 6749 §4.4.3: NO emite refresh_token porque la máquina puede re-autenticarse directo.',
      analogyHtml:
        'Un <strong>camión blindado de logística</strong> llegando a la bóveda de madrugada: ningún humano firma permiso; el vehículo enseña su credencial corporativa (<code>client_id</code> + <code>client_secret</code>) en la garita (<code>POST /token</code>) y recibe un pase temporal.',
      statusRationaleHtml:
        '<strong>¿Por qué NO emite <code>refresh_token</code>?</strong> Según <strong>RFC 6749 §4.4.3</strong>, no hay usuario humano al que evitarle un nuevo login. Al expirar el <code>access_token</code>, el microservicio vuelve a pedir uno con sus credenciales.',
      roles: [
        { role: 'Resource Owner', description: 'No existe usuario humano; actúa la propia identidad de servicio.' },
        { role: 'Client Confidencial', description: 'Microservicio, cron job o pipeline con secreto en vault o mTLS.' },
        { role: 'Authorization Server (:8000)', description: 'Valida Basic/body y emite access_token sin refresh_token.' },
        { role: 'Resource Server (:8001)', description: 'Verifica firma y scopes de máquina.' },
      ],
      transportMatrix: [
        { param: 'Authorization: Basic base64(id:secret)', location: 'HTTP Header (POST /token)', sensitive: true, note: 'Preferido por RFC 6749 §2.3.1.' },
        { param: 'grant_type=client_credentials&scope=...', location: 'POST Body', sensitive: false, note: 'Solicita solo scopes mínimos necesarios.' },
        { param: 'access_token', location: 'POST /token JSON (sin refresh_token)', sensitive: true, note: 'Cache-Control: no-store.' },
      ],
      diagramActors: [
        { id: 'client', label: 'Microservicio', sub: 'Backend Confidencial', color: '#38bdf8' },
        { id: 'as', label: 'Authorization Server', sub: ':8000 (/token)', color: '#22c55e' },
        { id: 'rs', label: 'Resource Server', sub: ':8001 (/api/*)', color: '#f59e0b' },
      ],
      diagramSteps: [
        { from: 'client', to: 'as', label: 'POST /token (grant_type=client_credentials + Basic Auth)', channel: 'Back-channel', tokenEvent: 'Autenticación directa M2M', detail: 'No existe navegador ni /authorize.' },
        { from: 'as', to: 'client', label: '200 OK → { access_token, expires_in } (SIN refresh_token)', channel: 'JSON no-store', tokenEvent: 'Nace access_token · SIN refresh_token', detail: 'RFC 6749 §4.4.3 prohíbe emitir refresh_token.' },
        { from: 'client', to: 'rs', label: 'GET /api/products (Authorization: Bearer)', channel: 'HTTP Header', tokenEvent: 'Acceso M2M con scopes', detail: 'El RS valida scopes de servicio.' },
      ],
      experiments: [
        { tag: 'Invalid Client', title: 'Secreto incorrecto', steps: 'Pulsa "Experimento: secreto incorrecto (401)".', expected: 'HTTP 401 invalid_client + WWW-Authenticate: Basic.' },
        { tag: 'No Refresh', title: 'Verificar ausencia de refresh_token', steps: 'Revisa el JSON emitido e intenta refrescar.', expected: 'No existe refresh_token.' },
        { tag: 'Scope 403', title: 'Mínimo privilegio', steps: 'Pide solo scope profile:read y llama /api/products.', expected: 'HTTP 403 insufficient_scope.' },
      ],
      devtools: {
        tabs: [
          '<strong>Regla de auditoría:</strong> Client Credentials NUNCA debe correr en un navegador real. Verlo en Chrome DevTools en producción es hallazgo crítico.',
        ],
        checks: [
          '<code>Authorization: Basic</code> o credenciales en body hacia <code>POST /token</code>.',
          'Respuesta <code>200 OK</code> con <code>Cache-Control: no-store</code> y SIN <code>refresh_token</code>.',
        ],
        neverSee: [
          '<strong>NUNCA</strong> ejecutar <code>client_credentials</code> desde SPA o app móvil.',
          '<strong>NUNCA</strong> pasar <code>client_secret</code> en query string.',
        ],
      },
    },
    {
      id: 'device-code',
      port: 3004,
      folder: 'Device Code',
      title: 'Device Authorization Grant (RFC 8628)',
      shortDesc: 'Vinculación en dos dispositivos (Smart TV, CLI, IoT) con user_code, verification_uri y polling controlado.',
      rfc: 'RFC 8628 · Device Authorization Grant',
      statusBadge: 'VIGENTE · TV / CLI / IoT',
      statusType: 'recommended',
      grantTypeLabel: 'urn:ietf:params:oauth:grant-type:device_code',
      practiceMode: 'device_code',
      usesBrowserRedirect: false,
      needsConfidentialSecretInMock: false,
      keyTakeaway: 'El dispositivo muestra user_code + verification_uri y hace polling manejando authorization_pending y slow_down.',
      analogyHtml:
        'Iniciar sesión en <strong>Netflix o YouTube en un Smart TV</strong>: la TV pide un código corto (<code>user_code</code>) y muestra una URL/QR (<code>verification_uri</code>). Tú apruebas desde tu celular mientras la TV hace <em>polling</em> respetando el <code>interval</code>.',
      statusRationaleHtml:
        '<strong>Vigente para TV/CLI/IoT:</strong> evita pedir contraseñas en dispositivos sin navegador. Cuidado con ataques de <strong>Device Code Phishing</strong>.',
      roles: [
        { role: 'Device Client (TV/CLI)', description: 'Inicia /device_authorization y hace polling en /token respetando interval.' },
        { role: 'Secondary Device', description: 'Teléfono/PC donde el usuario aprueba user_code.' },
        { role: 'Authorization Server (:8000)', description: 'Controla rate-limiting (authorization_pending / slow_down) y emite tokens.' },
        { role: 'Resource Server (:8001)', description: 'Valida Bearer tokens del dispositivo.' },
      ],
      transportMatrix: [
        { param: 'user_code + verification_uri', location: 'Pantalla TV/CLI → Usuario', sensitive: false, note: 'Código corto fácil de escribir sin caracteres ambiguos.' },
        { param: 'device_code', location: 'POST /token Body (Polling)', sensitive: true, note: 'Solo lo conoce el dispositivo; nunca va a la pantalla.' },
        { param: 'authorization_pending / slow_down', location: 'HTTP 400 JSON en Polling', sensitive: false, note: 'Ante slow_down se debe sumar +5s al intervalo.' },
      ],
      diagramActors: [
        { id: 'device', label: 'TV / CLI', sub: 'Device Client', color: '#38bdf8' },
        { id: 'as', label: 'Authorization Server', sub: ':8000', color: '#22c55e' },
        { id: 'user', label: 'Usuario + Móvil', sub: 'verification_uri', color: '#a855f7' },
        { id: 'rs', label: 'Resource Server', sub: ':8001', color: '#f59e0b' },
      ],
      diagramSteps: [
        { from: 'device', to: 'as', label: 'POST /device_authorization (client_id + scope)', channel: 'Back-channel', tokenEvent: 'Solicita códigos', detail: 'Sin redirect_uri.' },
        { from: 'as', to: 'device', label: '200 OK → device_code, user_code, verification_uri, interval', channel: 'JSON', tokenEvent: 'Nacen device_code y user_code', detail: 'Intervalo típico 5s.' },
        { from: 'device', to: 'user', label: 'Muestra user_code + verification_uri / QR', channel: 'Visual', tokenEvent: 'Separación de dispositivos', detail: 'El usuario ingresa el código en su navegador secundario.' },
        { from: 'user', to: 'as', label: 'Aprobar o denegar user_code en verification_uri', channel: 'Navegador secundario', tokenEvent: 'Consentimiento', detail: 'Autenticación completa con soporte MFA.' },
        { from: 'device', to: 'as', label: 'Polling POST /token → pending / slow_down / 200 OK', channel: 'Polling controlado', tokenEvent: 'Muere device_code · Nacen tokens', detail: 'Al aprobar, el siguiente poll devuelve access_token + refresh_token.' },
        { from: 'device', to: 'rs', label: 'GET /api/profile y /api/products (Bearer)', channel: 'HTTP Header', tokenEvent: 'Consumo protegido', detail: 'El dispositivo ya está vinculado.' },
      ],
      experiments: [
        { tag: 'Pending', title: 'Poll antes de aprobar', steps: 'Ejecuta 1 ciclo de polling antes de autorizar.', expected: '400 authorization_pending.' },
        { tag: 'Slow Down', title: '2 polls rápidos consecutivos', steps: 'Pulsa "2 polls rápidos".', expected: '400 slow_down (+5s al intervalo).' },
        { tag: 'Denied', title: 'Denegar en verification_uri', steps: 'Aprueba como "Denegar" y haz poll.', expected: '400 access_denied.' },
      ],
      devtools: {
        tabs: [
          '<strong>Network / Inspector:</strong> Revisa secuencia <code>400 authorization_pending</code> → <code>400 slow_down</code> → <code>200 OK</code>.',
        ],
        checks: [
          '<code>grant_type=urn:ietf:params:oauth:grant-type:device_code</code>.',
          'Respuestas 400 estándar según RFC 8628 §3.5.',
        ],
        neverSee: [
          '<strong>NUNCA</strong> mostrar <code>device_code</code> al usuario en pantalla.',
          '<strong>NUNCA</strong> ignorar <code>slow_down</code> o hacer polling sin pausa.',
        ],
      },
    },
    {
      id: 'implicit-deprecated',
      port: 3005,
      folder: 'Implicit (Deprecated)',
      title: 'Implicit Grant (DEPRECADO)',
      shortDesc: 'Antipatrón response_type=token que expone el access_token en el fragmento # de la URL, sin PKCE ni refresh_token.',
      rfc: 'RFC 6749 §4.2 (Obsoleto) · RFC 9700 · Eliminado en OAuth 2.1',
      statusBadge: 'DEPRECADO · NO USAR',
      statusType: 'deprecated',
      grantTypeLabel: 'response_type=token',
      practiceMode: 'implicit',
      usesBrowserRedirect: true,
      needsConfidentialSecretInMock: false,
      keyTakeaway: 'Exposición de #access_token en historial/XSS, sin autenticación de cliente y sin refresh_token. Migrar a Code + PKCE.',
      analogyHtml:
        'En lugar de darte un ticket cerrado, el portero <strong>grita el código de tu cerradura y lo escribe en la pizarra del pasillo</strong> (<code>#access_token=...</code> en la URL). Cualquier historial, extensión o script XSS lo copia.',
      statusRationaleHtml:
        '<strong>Eliminado en OAuth 2.1:</strong> expone el token en la URL, carece de PKCE, permite inyección de tokens y no emite <code>refresh_token</code>. <strong>Migración obligatoria:</strong> Authorization Code + PKCE (<code>S256</code>).',
      roles: [
        { role: 'Resource Owner', description: 'Su token queda visible en la barra de direcciones e historial.' },
        { role: 'SPA Legada', description: 'Lee window.location.hash; vulnerable a robo por XSS.' },
        { role: 'Authorization Server', description: 'Entrega #access_token en 302 Location sin /token.' },
        { role: 'Resource Server', description: 'No puede distinguir un token legítimo de uno robado del fragmento.' },
      ],
      transportMatrix: [
        { param: 'response_type=token', location: 'Query string (GET /authorize)', sensitive: false, note: 'Indicador directo de flujo obsoleto.' },
        { param: 'access_token', location: 'URL Fragment (#access_token=...)', sensitive: true, note: 'RIESGO CRÍTICO: historial, extensiones, XSS, Referer.' },
        { param: 'refresh_token', location: 'NO EMITIDO', sensitive: false, note: 'Prohibido por RFC 6749 §4.2.2.' },
      ],
      diagramActors: [
        { id: 'user', label: 'Navegador / Historial', sub: 'Fragmento # expuesto', color: '#ef4444' },
        { id: 'client', label: 'SPA Legada', sub: 'JS lee #hash', color: '#f59e0b' },
        { id: 'as', label: 'Authorization Server', sub: ':8000', color: '#22c55e' },
        { id: 'rs', label: 'Resource Server', sub: ':8001', color: '#38bdf8' },
      ],
      diagramSteps: [
        { from: 'client', to: 'as', label: 'GET /authorize?response_type=token&state=...', channel: 'Front-channel sin PKCE', tokenEvent: 'Sin prueba criptográfica', detail: 'Petición directa de token.' },
        { from: 'as', to: 'user', label: '302 Found → Location: redirect_uri#access_token=<JWT>', channel: 'URL Fragment (#)', tokenEvent: 'PELIGRO: access_token expuesto en URL', danger: true, detail: 'El token viaja en el fragmento sin refresh_token.' },
        { from: 'user', to: 'client', label: 'JS lee window.location.hash', channel: 'DOM / Superficie XSS', tokenEvent: 'Cualquier script/extensión puede robarlo', danger: true, detail: 'Exposición total en el navegador.' },
        { from: 'client', to: 'rs', label: 'GET /api/profile (Bearer)', channel: 'HTTP Header', tokenEvent: 'Sin refresh_token tras 401', detail: 'Al expirar no hay renovación limpia.' },
      ],
      experiments: [
        { tag: 'Fragment Leak', title: 'Ver #access_token completo en Location 302', steps: 'Ejecuta el flujo Implicit y observa la URL resultante.', expected: 'El JWT completo aparece tras # sin POST /token.' },
        { tag: 'XSS Exposure', title: 'Leer token desde JS', steps: 'Pulsa el botón de simulación de lectura JS.', expected: 'Demuestra el riesgo frente a XSS y scripts de terceros.' },
      ],
      devtools: {
        tabs: [
          '<strong>Network (Preserve log):</strong> Mira el header <code>Location</code> del <code>302 Found</code>: contiene <code>#access_token=...</code> completo.',
          '<strong>Console:</strong> <code>window.location.hash</code> expone el token en claro.',
        ],
        checks: [
          'Identificar <code>response_type=token</code> y ausencia de <code>POST /token</code> como hallazgo de seguridad.',
        ],
        neverSee: [
          '<strong>NUNCA</strong> usar <code>response_type=token</code> en apps nuevas; migrar a PKCE <code>S256</code>.',
        ],
      },
    },
    {
      id: 'ropc-deprecated',
      port: 3006,
      folder: 'Resource Owner Password (Deprecated)',
      title: 'Resource Owner Password — ROPC (DEPRECADO)',
      shortDesc: 'Antipatrón grant_type=password eliminado en OAuth 2.1 por entregar usuario y contraseña directamente al cliente.',
      rfc: 'RFC 6749 §4.3 (Obsoleto) · RFC 9700 §2.4 · Eliminado en OAuth 2.1',
      statusBadge: 'ELIMINADO EN OAuth 2.1',
      statusType: 'deprecated',
      grantTypeLabel: 'grant_type=password',
      practiceMode: 'ropc',
      usesBrowserRedirect: false,
      needsConfidentialSecretInMock: false,
      keyTakeaway: 'Rompe la delegación de OAuth, expone contraseñas al cliente e impide MFA/Passkeys/SSO.',
      analogyHtml:
        'Entregar tu <strong>tarjeta bancaria y tu PIN escrito en un papel</strong> a un mensajero para que él saque dinero por ti: aunque prometa olvidar el PIN, ya vio tu credencial maestra y no funciona con huella o MFA.',
      statusRationaleHtml:
        '<strong>Eliminado en OAuth 2.1:</strong> expone contraseñas al cliente, fomenta phishing y rompe MFA/WebAuthn/SSO. Reemplazar por <strong>Authorization Code + PKCE</strong> (con usuario) o <strong>Client Credentials</strong> (sin usuario).',
      roles: [
        { role: 'Resource Owner', description: 'Escribe su contraseña dentro del formulario del cliente (antipatrón).' },
        { role: 'Client (Antipatrón)', description: 'Tiene acceso en claro a username/password y los reenvía a /token.' },
        { role: 'Authorization Server', description: 'Emite tokens sin pantalla de consentimiento ni MFA (en Mock responde Deprecation: true).' },
        { role: 'Resource Server', description: 'Recibe un token sin garantías de delegación moderna.' },
      ],
      transportMatrix: [
        { param: 'grant_type=password', location: 'POST /token Body', sensitive: false, note: 'Eliminado oficialmente en OAuth 2.1.' },
        { param: 'username + password', location: 'POST /token Body en texto plano', sensitive: true, note: 'RIESGO CRÍTICO: el cliente captura la contraseña primaria.' },
        { param: 'Deprecation: true', location: 'Response Headers', sensitive: false, note: 'Señal de flujo obsoleto en auditoría.' },
      ],
      diagramActors: [
        { id: 'user', label: 'Resource Owner', sub: 'Entrega clave al Cliente', color: '#ef4444' },
        { id: 'client', label: 'Client (Antipatrón)', sub: 'Ve password en claro', color: '#f59e0b' },
        { id: 'as', label: 'Authorization Server', sub: ':8000 (/token)', color: '#22c55e' },
        { id: 'rs', label: 'Resource Server', sub: ':8001 (/api/*)', color: '#38bdf8' },
      ],
      diagramSteps: [
        { from: 'user', to: 'client', label: 'Usuario ingresa username + password DENTRO del cliente', channel: 'Formulario del cliente', tokenEvent: 'PELIGRO: cliente captura la contraseña', danger: true, detail: 'Destruye el aislamiento de credenciales de OAuth.' },
        { from: 'client', to: 'as', label: 'POST /token (grant_type=password&username=...&password=...)', channel: 'POST Body', tokenEvent: 'Imposible MFA / Passkeys / SSO', danger: true, detail: 'El cliente reenvía las credenciales maestras.' },
        { from: 'as', to: 'client', label: '200 OK + Deprecation: true (en OAuth 2.1 → 400 unsupported_grant_type)', channel: 'JSON Response', tokenEvent: 'Tokens emitidos sin consentimiento', detail: 'Los servidores modernos deben rechazar este grant.' },
        { from: 'client', to: 'rs', label: 'GET /api/profile y /api/products (Bearer)', channel: 'HTTP Header', tokenEvent: 'Consumo protegido', detail: 'Acceso con modelo de seguridad degradado.' },
      ],
      experiments: [
        { tag: 'Password Leak', title: 'Auditar password en body y header Deprecation', steps: 'Carga usuario efímero y envía grant_type=password.', expected: 'Verás password=... enviado por el cliente y Deprecation: true.' },
        { tag: 'OAuth 2.1', title: 'Decidir reemplazo correcto', steps: '¿Qué flujo usar con usuario humano vs sin usuario vs TV/CLI?', expected: 'PKCE (usuario), Client Credentials (M2M), Device Code (TV/CLI).' },
      ],
      devtools: {
        tabs: [
          '<strong>Network → Payload:</strong> Detecta <code>grant_type=password</code> junto a <code>password=...</code>.',
          '<strong>Headers:</strong> Comprueba <code>Deprecation: true</code> y <code>X-OAuth-Warning</code>.',
        ],
        checks: [
          'Reportar cualquier uso de <code>grant_type=password</code> como hallazgo de seguridad en auditorías OAuth 2.1.',
        ],
        neverSee: [
          '<strong>NUNCA</strong> usar ROPC en aplicaciones nuevas ni hardcodear contraseñas.',
        ],
      },
    },
  ];

  global.OAUTH_FLOWS = FLOWS;
})(window);
