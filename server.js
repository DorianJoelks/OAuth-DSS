'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');
const { loadLabEnv } = require('./_shared/env');

const DOCS_DIR = path.join(__dirname, 'docs');
const env = loadLabEnv(__dirname, { PORT: 3000 });

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(data, null, 2));
}

const server = http.createServer(async (req, res) => {
  try {
    const parsedUrl = new URL(req.url, `http://localhost:${env.port}`);
    let pathname = parsedUrl.pathname;

    if (pathname === '/api/proxy' && req.method === 'POST') {
      const payload = JSON.parse((await readBody(req)) || '{}');
      const targetUrl = String(payload.url || '');
      const method = String(payload.method || 'GET').toUpperCase();
      const headers = { ...(payload.headers || {}) };
      const body = payload.body !== undefined ? String(payload.body) : undefined;

      let parsedTarget;
      try {
        parsedTarget = new URL(targetUrl);
      } catch {
        return sendJson(res, 400, { error: 'URL destino inválida' });
      }

      const allowedHosts = new Set([
        'localhost',
        '127.0.0.1',
        new URL(env.authServerUrl).hostname,
        new URL(env.resourceServerUrl).hostname,
      ]);
      if (!allowedHosts.has(parsedTarget.hostname)) {
        return sendJson(res, 403, { error: 'Destino no permitido por el proxy local.' });
      }

      try {
        const upstream = await fetch(targetUrl, {
          method,
          headers,
          body: ['GET', 'HEAD'].includes(method) ? undefined : body,
          redirect: 'manual',
        });
        const rawBody = await upstream.text();
        const respHeaders = {};
        upstream.headers.forEach((v, k) => (respHeaders[k] = v));
        let json = null;
        try {
          json = JSON.parse(rawBody);
        } catch {}
        return sendJson(res, 200, {
          response: { status: upstream.status, statusText: upstream.statusText, headers: respHeaders, rawBody, json },
        });
      } catch (err) {
        return sendJson(res, 502, {
          error: 'upstream_unreachable',
          message: `No se pudo conectar a ${targetUrl}: ${err.message}. Cambia a "Simulador Integrado" en la barra superior para practicar sin red al taller.`,
        });
      }
    }

    if (pathname === '/callback') pathname = '/callback.html';
    if (pathname === '/') pathname = '/index.html';

    const safeRel = path.normalize(pathname).replace(/^(\.\.[/\\])+/, '');
    const filePath = path.join(DOCS_DIR, safeRel);

    if (filePath.startsWith(DOCS_DIR) && fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
      const ext = path.extname(filePath);
      res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
      res.end(fs.readFileSync(filePath));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('404 Not Found');
  } catch (err) {
    sendJson(res, 500, { error: err.message });
  }
});

server.listen(env.port, () => {
  console.log(`\n=============================================================`);
  console.log(` OAuth 2.0 Security Workbench — Panel Principal Unificado`);
  console.log(`=============================================================`);
  console.log(` Panel Web       : http://localhost:${env.port}`);
  console.log(` Callback local  : http://localhost:${env.port}/callback`);
  console.log(` Proxy taller    : ${env.authServerUrl} / ${env.resourceServerUrl}`);
  console.log(`=============================================================\n`);
});
