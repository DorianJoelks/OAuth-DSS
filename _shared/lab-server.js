'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');
const { loadLabEnv } = require('./env');
const { createMockOAuthServer } = require('./mock-oauth-server');

const UI_DIR = path.join(__dirname, 'ui');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 1024 * 1024) {
        reject(new Error('Body demasiado grande'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res, status, data, headers = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(JSON.stringify(data, null, 2));
}

function renderCallbackPage(flowConfig, env) {
  return `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Callback OAuth 2.0 — ${flowConfig.title}</title>
  <link rel="stylesheet" href="/assets/styles.css" />
</head>
<body>
  <main class="container" style="max-width:860px;padding-top:2rem;">
    <section class="panel">
      <div class="badge-row">
        <span class="pill pill-info">CALLBACK LOCAL</span>
        <span class="pill pill-muted">http://localhost:${env.port}/callback</span>
      </div>
      <h1>Respuesta capturada desde el Authorization Server</h1>
      <p class="muted">Inspecciona exactamente qué llegó en la <strong>query string (?)</strong> vs. el <strong>fragmento (#)</strong> y abre Chrome DevTools → <code>Network</code> (activa <em>Preserve log</em>) para ver la respuesta <code>302 Found</code> previa.</p>
      <div id="callback-output" class="code-box">Analizando URL actual...</div>
      <div id="fragment-warning" class="alert alert-danger" style="display:none;margin-top:1rem;"></div>
      <div class="btn-row" style="margin-top:1rem;">
        <button id="btn-send-back" class="btn btn-primary" type="button">Enviar parámetros al laboratorio</button>
        <button id="btn-copy-code" class="btn btn-secondary" type="button">Copiar valor principal</button>
        <a class="btn btn-ghost" href="/">Volver al laboratorio</a>
      </div>
      <p id="status-msg" class="muted" style="margin-top:.75rem;"></p>
    </section>
  </main>
  <script>
    (function() {
      const searchParams = Object.fromEntries(new URLSearchParams(window.location.search).entries());
      const hashRaw = window.location.hash.startsWith('#') ? window.location.hash.slice(1) : '';
      const fragmentParams = Object.fromEntries(new URLSearchParams(hashRaw).entries());
      const payload = {
        full_url: window.location.href,
        query_params: searchParams,
        fragment_params: fragmentParams
      };
      document.getElementById('callback-output').textContent = JSON.stringify(payload, null, 2);

      if (fragmentParams.access_token) {
        const warn = document.getElementById('fragment-warning');
        warn.style.display = 'block';
        warn.innerHTML = '<strong>Alerta de Seguridad (Implicit Flow):</strong> El <code>access_token</code> llegó en el fragmento <code>#</code> de la URL. Cualquier script JS en esta página, extensión o historial del navegador puede leerlo directamente.';
      }

      const mainValue = searchParams.code || fragmentParams.access_token || searchParams.error || fragmentParams.error || '';
      document.getElementById('btn-copy-code').addEventListener('click', async () => {
        if (!mainValue) return;
        await navigator.clipboard.writeText(mainValue);
        document.getElementById('status-msg').textContent = 'Valor copiado al portapapeles.';
      });

      document.getElementById('btn-send-back').addEventListener('click', () => {
        const storageKey = 'oauth2_lab_callback_${flowConfig.id}';
        localStorage.setItem(storageKey, JSON.stringify({ ...payload, capturedAt: Date.now() }));
        if (window.opener && !window.opener.closed) {
          window.opener.postMessage({ type: 'oauth2-lab-callback', flowId: '${flowConfig.id}', payload }, window.location.origin);
          document.getElementById('status-msg').textContent = 'Parámetros enviados a la pestaña principal del laboratorio.';
        } else {
          document.getElementById('status-msg').textContent = 'Parámetros guardados en localStorage. Vuelve a la página principal del laboratorio para cargarlos automáticamente.';
        }
      });
    })();
  </script>
</body>
</html>`;
}

function startLabServer({ labDir, flowConfig, defaultPort }) {
  const env = loadLabEnv(labDir, { PORT: defaultPort });
  const mockServer = createMockOAuthServer(env);

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url, `http://localhost:${env.port}`);
      const pathname = parsedUrl.pathname;

      // 1. Mock Authorization Server & Resource Server
      if (pathname.startsWith('/mock/')) {
        const rawBody = ['POST', 'PUT', 'PATCH'].includes(req.method) ? await readBody(req) : '';
        await mockServer.handle(req, res, parsedUrl, rawBody);
        return;
      }

      // 2. Callback local para flujos basados en navegador
      if (pathname === '/callback' && req.method === 'GET') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(renderCallbackPage(flowConfig, env));
        return;
      }

      // 3. Configuración pública del laboratorio (sin exponer secretos reales de .env)
      if (pathname === '/api/config' && req.method === 'GET') {
        const mockMeta = mockServer.getMockMeta();
        return sendJson(res, 200, {
          flow: flowConfig,
          env: {
            port: env.port,
            defaultMockMode: env.mockMode,
            authServerUrl: env.authServerUrl,
            resourceServerUrl: env.resourceServerUrl,
            authorizePath: env.authorizePath,
            tokenPath: env.tokenPath,
            deviceAuthPath: env.deviceAuthPath,
            profilePath: env.profilePath,
            productsPath: env.productsPath,
            clientId: env.clientId,
            hasConfiguredClientSecret: Boolean(env.clientSecret),
            redirectUri: env.redirectUri,
            localCallbackUri: env.localCallbackUri,
            scopes: env.scopes,
          },
          mock: {
            authServerUrl: `http://localhost:${env.port}/mock/as`,
            resourceServerUrl: `http://localhost:${env.port}/mock/rs`,
            authorizePath: '/authorize',
            tokenPath: '/token',
            deviceAuthPath: '/device_authorization',
            profilePath: '/api/profile',
            productsPath: '/api/products',
            ephemeralClientSecret: mockMeta.ephemeralClientSecret,
            ephemeralDemoUsername: mockMeta.ephemeralDemoUsername,
            ephemeralDemoPassword: mockMeta.ephemeralDemoPassword,
          },
        });
      }

      // 4. Proxy transparente para llamadas desde la UI hacia el servidor real o local (evita CORS y muestra HTTP crudo)
      if (pathname === '/api/proxy' && req.method === 'POST') {
        const rawBody = await readBody(req);
        let payload;
        try {
          payload = JSON.parse(rawBody || '{}');
        } catch {
          return sendJson(res, 400, { error: 'JSON inválido en /api/proxy' });
        }

        const targetUrl = String(payload.url || '');
        const method = String(payload.method || 'GET').toUpperCase();
        const headers = { ...(payload.headers || {}) };
        const body = payload.body !== undefined ? String(payload.body) : undefined;

        let parsedTarget;
        try {
          parsedTarget = new URL(targetUrl);
        } catch {
          return sendJson(res, 400, { error: 'URL destino inválida.' });
        }

        // Restringir el proxy a orígenes permitidos (localhost, 127.0.0.1 o los servidores configurados del taller)
        const allowedHosts = new Set([
          'localhost',
          '127.0.0.1',
          new URL(env.authServerUrl).hostname,
          new URL(env.resourceServerUrl).hostname,
        ]);
        if (!allowedHosts.has(parsedTarget.hostname)) {
          return sendJson(res, 403, {
            error: 'target_not_allowed',
            message: `Por seguridad, el proxy solo permite destinos locales o los servidores configurados del taller (${[
              ...allowedHosts,
            ].join(', ')}).`,
          });
        }

        const startedAt = Date.now();
        try {
          const upstream = await fetch(targetUrl, {
            method,
            headers,
            body: ['GET', 'HEAD'].includes(method) ? undefined : body,
            redirect: 'manual',
          });
          const elapsedMs = Date.now() - startedAt;
          const respText = await upstream.text();
          const respHeaders = {};
          upstream.headers.forEach((v, k) => {
            respHeaders[k] = v;
          });
          let parsedJson = null;
          try {
            parsedJson = JSON.parse(respText);
          } catch {
            // respuesta no JSON
          }

          return sendJson(res, 200, {
            request: {
              method,
              url: targetUrl,
              headers,
              body: ['GET', 'HEAD'].includes(method) ? null : body,
            },
            response: {
              status: upstream.status,
              statusText: upstream.statusText,
              elapsedMs,
              headers: respHeaders,
              rawBody: respText,
              json: parsedJson,
            },
          });
        } catch (err) {
          return sendJson(res, 502, {
            error: 'upstream_unreachable',
            message: `No se pudo conectar a ${targetUrl}: ${err.message}. Si el servidor del taller (172.29.81.80) no está accesible desde tu red actual, activa el "Modo Simulador Local (Mock)" en la barra superior o ejecuta con MOCK_MODE=true.`,
          });
        }
      }

      // 5. Archivos estáticos compartidos de la UI
      if (pathname === '/' || pathname === '/index.html') {
        const html = fs.readFileSync(path.join(UI_DIR, 'index.html'), 'utf8');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }

      if (pathname.startsWith('/assets/')) {
        const rel = path.basename(pathname);
        const assetPath = path.join(UI_DIR, rel);
        if (fs.existsSync(assetPath) && fs.statSync(assetPath).isFile()) {
          const ext = path.extname(assetPath);
          res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
          res.end(fs.readFileSync(assetPath));
          return;
        }
      }

      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('404 Not Found');
    } catch (err) {
      sendJson(res, 500, { error: 'internal_error', message: err.message });
    }
  });

  server.listen(env.port, () => {
    console.log(`\n=============================================================`);
    console.log(` OAuth 2.0 Security Lab — ${flowConfig.title}`);
    console.log(`=============================================================`);
    console.log(` URL local       : http://localhost:${env.port}`);
    console.log(` Callback local  : http://localhost:${env.port}/callback`);
    console.log(` Modo inicial    : ${env.mockMode ? 'SIMULADOR LOCAL (MOCK_MODE=true)' : 'SERVIDOR DEL TALLER (172.29.81.80)'}`);
    console.log(` Auth Server     : ${env.mockMode ? `http://localhost:${env.port}/mock/as` : env.authServerUrl}`);
    console.log(` Resource Server : ${env.mockMode ? `http://localhost:${env.port}/mock/rs` : env.resourceServerUrl}`);
    console.log(` Client ID       : ${env.clientId}`);
    console.log(` Redirect URI    : ${env.redirectUri}`);
    console.log(`=============================================================\n`);
  });

  return server;
}

module.exports = { startLabServer };
