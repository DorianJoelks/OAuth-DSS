(function (global) {
  'use strict';

  function base64UrlFromBytes(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function generateRandomBase64Url(byteLength = 32) {
    const bytes = new Uint8Array(byteLength);
    crypto.getRandomValues(bytes);
    return base64UrlFromBytes(bytes);
  }

  async function computePkceS256(codeVerifier) {
    const data = new TextEncoder().encode(codeVerifier);
    const digest = await crypto.subtle.digest('SHA-256', data);
    return base64UrlFromBytes(new Uint8Array(digest));
  }

  function decodeBase64UrlToText(part) {
    const normalized = part.replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    const binary = atob(normalized + pad);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  }

  function decodeJwtLocal(token) {
    const trimmed = String(token || '').trim();
    if (!trimmed) return { ok: false, error: 'Token vacío.' };
    const parts = trimmed.split('.');
    if (parts.length !== 3) {
      return {
        ok: false,
        opaque: true,
        error:
          'Este token no tiene 3 segmentos separados por punto (puede ser un token opaco, no un JWT). El Resource Server deberá validarlo vía introspección.',
      };
    }
    try {
      const header = JSON.parse(decodeBase64UrlToText(parts[0]));
      const payload = JSON.parse(decodeBase64UrlToText(parts[1]));
      const now = Math.floor(Date.now() / 1000);
      const remainingSeconds = typeof payload.exp === 'number' ? payload.exp - now : null;
      return {
        ok: true,
        header,
        payload,
        signaturePreview: `${parts[2].slice(0, 18)}... (${parts[2].length} chars Base64URL)`,
        remainingSeconds,
        isExpired: remainingSeconds !== null ? remainingSeconds <= 0 : null,
      };
    } catch (err) {
      return { ok: false, error: `Error decodificando JWT: ${err.message}` };
    }
  }

  function buildBasicAuth(clientId, clientSecret) {
    return 'Basic ' + btoa(`${clientId}:${clientSecret}`);
  }

  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toCurlCommand({ method, url, headers = {}, body = null }) {
    const parts = [`curl -i -X ${method}`];
    for (const [k, v] of Object.entries(headers)) {
      parts.push(`-H "${k}: ${String(v).replace(/"/g, '\\"')}"`);
    }
    if (body && !['GET', 'HEAD'].includes(method.toUpperCase())) {
      parts.push(`--data "${String(body).replace(/"/g, '\\"')}"`);
    }
    parts.push(`"${url}"`);
    return parts.join(' \\\n  ');
  }

  global.OAuthCryptoTools = {
    generateRandomBase64Url,
    computePkceS256,
    decodeJwtLocal,
    buildBasicAuth,
    escapeHtml,
    toCurlCommand,
  };
})(window);
