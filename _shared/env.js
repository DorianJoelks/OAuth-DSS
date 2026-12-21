'use strict';

const fs = require('node:fs');
const path = require('node:path');

/**
 * Parser ligero de archivos .env (sin dependencias externas).
 * Respeta variables ya definidas en process.env.
 */
function parseEnvFile(filePath) {
  if (!fs.existsSync(filePath)) return {};
  const content = fs.readFileSync(filePath, 'utf8');
  const parsed = {};

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIndex = line.indexOf('=');
    if (eqIndex === -1) continue;

    const key = line.slice(0, eqIndex).trim();
    let value = line.slice(eqIndex + 1).trim();

    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    parsed[key] = value;
  }
  return parsed;
}

function loadLabEnv(labDir, defaults = {}) {
  const rootEnv = parseEnvFile(path.resolve(labDir, '..', '.env'));
  const localEnv = parseEnvFile(path.resolve(labDir, '.env'));

  const get = (key, fallback = '') => {
    if (process.env[key] !== undefined && process.env[key] !== '') {
      return process.env[key];
    }
    if (localEnv[key] !== undefined && localEnv[key] !== '') {
      return localEnv[key];
    }
    if (rootEnv[key] !== undefined && rootEnv[key] !== '') {
      return rootEnv[key];
    }
    if (defaults[key] !== undefined) {
      return String(defaults[key]);
    }
    return fallback;
  };

  const port = Number.parseInt(get('PORT', defaults.PORT || 3000), 10);
  const mockMode = ['1', 'true', 'yes', 'on'].includes(
    get('MOCK_MODE', defaults.MOCK_MODE || 'false').toLowerCase()
  );

  return {
    port,
    host: get('HOST', '127.0.0.1'),
    mockMode,
    authServerUrl: get('AUTH_SERVER_URL', 'http://172.29.81.80:8000').replace(/\/+$/, ''),
    resourceServerUrl: get('RESOURCE_SERVER_URL', 'http://172.29.81.80:8001').replace(/\/+$/, ''),
    authorizePath: get('AUTHORIZE_PATH', '/authorize'),
    tokenPath: get('TOKEN_PATH', '/token'),
    deviceAuthPath: get('DEVICE_AUTH_PATH', '/device_authorization'),
    profilePath: get('PROFILE_PATH', '/api/profile'),
    productsPath: get('PRODUCTS_PATH', '/api/products'),
    clientId: get('CLIENT_ID', 'cli_1e8abd8695bcaafb'),
    clientSecret: get('CLIENT_SECRET', ''),
    redirectUri: get('REDIRECT_URI', 'https://www.tryhackme.com'),
    localCallbackUri: `http://localhost:${port}/callback`,
    scopes: get('SCOPES', 'profile:read products:read'),
    mockAccessTokenTtl: Number.parseInt(get('MOCK_ACCESS_TOKEN_TTL', '120'), 10),
    mockRefreshTokenTtl: Number.parseInt(get('MOCK_REFRESH_TOKEN_TTL', '3600'), 10),
  };
}

module.exports = { loadLabEnv, parseEnvFile };
