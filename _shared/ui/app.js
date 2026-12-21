(async function () {
  'use strict';

  const {
    generateRandomBase64Url,
    computePkceS256,
    decodeJwtLocal,
    buildBasicAuth,
    escapeHtml,
    toCurlCommand,
  } = window.OAuthCryptoTools;

  const state = {
    config: null,
    mode: 'real',
    activeStep: 0,
    pkceVerifier: '',
    pkceChallenge: '',
    oauthState: '',
    authCode: '',
    deviceCode: '',
    userCode: '',
    verificationUri: '',
    verificationUriComplete: '',
    accessToken: '',
    refreshToken: '',
    previousRefreshToken: '',
    expiresIn: null,
    lastCurl: '',
    lifecycle: {
      code: 'No generado aún',
      pkce: 'No aplicable / pendiente',
      access: 'Sin emitir',
      refresh: 'Sin emitir',
    },
  };

  async function init() {
    const res = await fetch('/api/config');
    state.config = await res.json();
    state.mode = state.config.env.defaultMockMode ? 'mock' : 'real';

    document.getElementById('mode-select').value = state.mode;
    renderHeaderAndStaticSections();
    applyModeToInputs();
    renderFlowSpecificPractice();
    renderDiagram();
    renderTokenState();
    wireGlobalHandlers();
    checkStoredCallback();
  }

  function getActiveEndpoints() {
    const authBase = document.getElementById('inp-auth-server').value.trim().replace(/\/+$/, '');
    const rsBase = document.getElementById('inp-resource-server').value.trim().replace(/\/+$/, '');
    const src = state.mode === 'mock' ? state.config.mock : state.config.env;
    return {
      authorizeUrl: `${authBase}${src.authorizePath}`,
      tokenUrl: `${authBase}${src.tokenPath}`,
      deviceAuthUrl: `${authBase}${src.deviceAuthPath}`,
      profileUrl: `${rsBase}${src.profilePath}`,
      productsUrl: `${rsBase}${src.productsPath}`,
      expireUrl: `http://localhost:${state.config.env.port}/mock/as/expire`,
    };
  }

  function applyModeToInputs() {
    const isMock = state.mode === 'mock';
    const src = isMock ? state.config.mock : state.config.env;
    const env = state.config.env;

    document.getElementById('inp-auth-server').value = src.authServerUrl;
    document.getElementById('inp-resource-server').value = src.resourceServerUrl;
    document.getElementById('inp-client-id').value = env.clientId;
    document.getElementById('inp-scopes').value = env.scopes;

    const redirectInput = document.getElementById('inp-redirect-uri');
    if (isMock && state.config.flow.usesBrowserRedirect) {
      redirectInput.value = env.localCallbackUri;
    } else {
      redirectInput.value = env.redirectUri;
    }

    const secretInput = document.getElementById('inp-client-secret');
    if (isMock && state.config.flow.needsConfidentialSecretInMock) {
      secretInput.value = state.config.mock.ephemeralClientSecret;
    } else if (!isMock) {
      secretInput.value = '';
    }

    const ep = getActiveEndpoints();
    document.getElementById('active-endpoints-mini').textContent = `AS: ${ep.tokenUrl}\nRS: ${ep.profileUrl}`;

    const banner = document.getElementById('mock-creds-banner');
    if (isMock) {
      banner.style.display = 'block';
      banner.innerHTML = `
        <strong>Modo Simulador Local (Mock) activo en <code>localhost:${env.port}</code>:</strong>
        Las peticiones se ejecutan contra el Authorization Server y Resource Server locales sin requerir red a <code>172.29.81.80</code>.
        Credenciales efímeras generadas solo para esta sesión en memoria →
        <code>client_secret</code>: <code>${escapeHtml(state.config.mock.ephemeralClientSecret)}</code> ·
        Usuario demo ROPC/Consent: <code>${escapeHtml(state.config.mock.ephemeralDemoUsername)}</code> /
        <code>${escapeHtml(state.config.mock.ephemeralDemoPassword)}</code>
      `;
    } else {
      banner.style.display = 'none';
    }
  }

  function renderHeaderAndStaticSections() {
    const flow = state.config.flow;
    document.title = `${flow.title} — OAuth 2.0 Security Lab`;
    document.getElementById('lab-title').textContent = flow.title;
    document.getElementById('lab-subtitle').textContent = flow.subtitle;
    document.getElementById('rfc-tag').textContent = flow.rfc;

    const statusClass =
      flow.statusType === 'recommended'
        ? 'pill-success'
        : flow.statusType === 'deprecated'
          ? 'pill-danger'
          : 'pill-info';

    document.getElementById('header-badges').innerHTML = `
      <span class="pill ${statusClass}">${escapeHtml(flow.statusBadge)}</span>
      <span class="pill pill-muted">Puerto ${state.config.env.port}</span>
      <span class="pill pill-muted">${escapeHtml(flow.grantTypeLabel)}</span>
    `;

    document.getElementById('analogy-text').innerHTML = flow.analogyHtml;
    const rationale = document.getElementById('status-rationale');
    rationale.innerHTML = flow.statusRationaleHtml;
    rationale.className = flow.statusType === 'deprecated' ? 'callout callout-danger' : 'callout';

    document.getElementById('roles-list').innerHTML = flow.roles
      .map((r) => `<li><strong>${escapeHtml(r.role)}:</strong> ${escapeHtml(r.description)}</li>`)
      .join('');

    document.getElementById('transport-tbody').innerHTML = flow.transportMatrix
      .map(
        (row) => `
        <tr>
          <td><code>${escapeHtml(row.param)}</code></td>
          <td><span class="pill pill-muted">${escapeHtml(row.location)}</span></td>
          <td><span class="pill ${row.sensitive ? 'pill-danger' : 'pill-info'}">${row.sensitive ? 'Alta / Secreto' : 'Pública / Transitoria'}</span></td>
          <td>${escapeHtml(row.note)}</td>
        </tr>`
      )
      .join('');

    document.getElementById('experiments-list').innerHTML = flow.experiments
      .map(
        (exp) => `
        <div class="experiment-card">
          <div class="badge-row" style="margin-bottom:.4rem;">
            <span class="pill pill-warn">${escapeHtml(exp.tag)}</span>
          </div>
          <strong>${escapeHtml(exp.title)}</strong>
          <p class="muted small" style="margin:.35rem 0;">${escapeHtml(exp.steps)}</p>
          <div class="small"><strong>Resultado esperado:</strong> ${escapeHtml(exp.expected)}</div>
        </div>`
      )
      .join('');

    document.getElementById('devtools-tabs').innerHTML = flow.devtools.tabs
      .map((t) => `<li>${t}</li>`)
      .join('');
    document.getElementById('devtools-checks').innerHTML = flow.devtools.checks
      .map((c) => `<li>${c}</li>`)
      .join('');
    document.getElementById('devtools-never').innerHTML = flow.devtools.neverSee
      .map((n) => `<li>${n}</li>`)
      .join('');

    const postmanMount = document.getElementById('postman-blocks');
    postmanMount.innerHTML = flow.postmanBlocks
      .map(
        (blk, i) => `
        <div class="subcard">
          <div class="section-head">
            <h3>${escapeHtml(blk.title)}</h3>
            <button class="btn btn-secondary btn-sm copy-postman-btn" data-idx="${i}" type="button">Copiar bloque</button>
          </div>
          <p class="muted small" style="margin-top:0;">${escapeHtml(blk.description)}</p>
          <pre class="code-box small-code" id="postman-code-${i}">${escapeHtml(blk.code)}</pre>
        </div>`
      )
      .join('');

    postmanMount.querySelectorAll('.copy-postman-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const idx = Number(btn.getAttribute('data-idx'));
        await navigator.clipboard.writeText(flow.postmanBlocks[idx].code);
        const orig = btn.textContent;
        btn.textContent = '¡Copiado!';
        setTimeout(() => (btn.textContent = orig), 1400);
      });
    });
  }

  function renderDiagram() {
    const flow = state.config.flow;
    window.OAuthDiagram.renderFlowDiagram({
      container: document.getElementById('svg-diagram-mount'),
      actors: flow.diagramActors,
      steps: flow.diagramSteps,
      activeStepIndex: state.activeStep,
      onSelectStep: (idx) => {
        state.activeStep = idx;
        renderDiagram();
      },
    });

    const step = flow.diagramSteps[state.activeStep];
    document.getElementById('step-inspector').innerHTML = `
      <div class="badge-row" style="margin-bottom:.45rem;">
        <span class="pill ${step.danger ? 'pill-danger' : 'pill-info'}">Paso ${state.activeStep + 1} de ${flow.diagramSteps.length}</span>
        <span class="pill pill-muted">${escapeHtml(step.channel)}</span>
        ${step.tokenEvent ? `<span class="pill pill-success">${escapeHtml(step.tokenEvent)}</span>` : ''}
      </div>
      <strong>${escapeHtml(step.label)}</strong>
      <p class="muted small" style="margin:.35rem 0 0;">${escapeHtml(step.detail)}</p>
    `;

    renderLifecycleCards();
  }

  function renderLifecycleCards() {
    const cards = [
      {
        title: 'authorization_code / device_code',
        status: state.lifecycle.code,
        cls: state.authCode || state.deviceCode ? 'active' : '',
      },
      {
        title: 'PKCE (code_verifier → S256)',
        status: state.lifecycle.pkce,
        cls: state.pkceChallenge ? 'active' : '',
      },
      {
        title: 'access_token (Bearer)',
        status: state.lifecycle.access,
        cls: state.lifecycle.access.includes('401') || state.lifecycle.access.includes('Expirado')
          ? 'expired'
          : state.accessToken
            ? 'active'
            : '',
      },
      {
        title: 'refresh_token (Rotación)',
        status: state.lifecycle.refresh,
        cls: state.refreshToken ? 'active' : '',
      },
    ];

    document.getElementById('lifecycle-cards').innerHTML = cards
      .map(
        (c) => `
        <div class="lifecycle-card ${c.cls}">
          <div style="font-weight:700;color:#cbd5e1;margin-bottom:.25rem;">${escapeHtml(c.title)}</div>
          <div class="muted">${escapeHtml(c.status)}</div>
        </div>`
      )
      .join('');
  }

  function renderFlowSpecificPractice() {
    const flow = state.config.flow;
    const mount = document.getElementById('flow-practice-mount');

    if (flow.practiceMode === 'pkce' || flow.practiceMode === 'auth_code') {
      const isPkce = flow.practiceMode === 'pkce';
      mount.innerHTML = `
        <div class="subcard">
          <h3>Paso A — ${isPkce ? 'Generar PKCE (S256) + state anti-CSRF y construir URL /authorize' : 'Generar state anti-CSRF y construir URL /authorize'}</h3>
          <div class="btn-row" style="margin-bottom:.75rem;">
            <button id="btn-gen-crypto" class="btn btn-primary btn-sm" type="button">
              ${isPkce ? '1. Generar code_verifier + code_challenge (S256) + state' : '1. Generar state aleatorio anti-CSRF'}
            </button>
            <button id="btn-build-auth-url" class="btn btn-secondary btn-sm" type="button">2. Armar URL /authorize</button>
            <button id="btn-open-auth-url" class="btn btn-primary btn-sm" type="button">3. Abrir en navegador (Login + Consent)</button>
            <button id="btn-copy-auth-url" class="btn btn-ghost btn-sm" type="button">Copiar URL</button>
          </div>
          <div class="form-grid">
            <label>
              <span>state (anti-CSRF — se valida al regresar al callback)</span>
              <input id="f-state" class="mono-input" type="text" />
            </label>
            ${
              isPkce
                ? `<label>
                    <span>code_verifier (43-128 chars, NUNCA sale en URL)</span>
                    <input id="f-verifier" class="mono-input" type="text" />
                  </label>
                  <label>
                    <span>code_challenge = BASE64URL(SHA-256(code_verifier)) sin '='</span>
                    <input id="f-challenge" class="mono-input" type="text" readonly />
                  </label>`
                : ''
            }
            <label>
              <span>URL /authorize generada</span>
              <input id="f-auth-url" class="mono-input" type="text" readonly />
            </label>
          </div>
        </div>

        <div class="subcard">
          <h3>Paso B — Intercambiar <code>authorization_code</code> en <code>POST /token</code> (Back-channel)</h3>
          <p class="muted small">Si usaste <code>https://www.tryhackme.com</code>, copia el parámetro <code>?code=...</code> de la barra de direcciones y pégalo aquí. Si usaste <code>http://localhost:${state.config.env.port}/callback</code>, haz clic en "Enviar parámetros al laboratorio".</p>
          <div class="form-grid">
            <label>
              <span>authorization_code recibido</span>
              <input id="f-auth-code" class="mono-input" type="text" placeholder="Pega aquí el ?code=..." />
            </label>
            <label>
              <span>state recibido en callback (verificación CSRF)</span>
              <input id="f-returned-state" class="mono-input" type="text" placeholder="Debe coincidir exactamente con state" />
            </label>
          </div>
          <div class="btn-row" style="margin-top:.75rem;">
            <button id="btn-exchange-code" class="btn btn-primary btn-sm" type="button">Intercambiar code en POST /token</button>
            ${
              isPkce
                ? `<button id="btn-corrupt-verifier" class="btn btn-danger btn-sm" type="button">Experimento: enviar code_verifier alterado (debe fallar)</button>`
                : `<button id="btn-auth-basic-toggle" class="btn btn-secondary btn-sm" type="button">Usar Basic Auth en /token: <span id="basic-flag">NO (body)</span></button>`
            }
            <button id="btn-tamper-redirect" class="btn btn-warn btn-sm" type="button">Experimento: alterar redirect_uri en /token</button>
          </div>
        </div>
      `;

      let useBasicInAuthCode = false;
      const basicBtn = document.getElementById('btn-auth-basic-toggle');
      if (basicBtn) {
        basicBtn.addEventListener('click', () => {
          useBasicInAuthCode = !useBasicInAuthCode;
          document.getElementById('basic-flag').textContent = useBasicInAuthCode ? 'SÍ (Header Basic)' : 'NO (body)';
        });
      }

      const regenerateCrypto = async () => {
        state.oauthState = generateRandomBase64Url(16);
        document.getElementById('f-state').value = state.oauthState;
        if (isPkce) {
          state.pkceVerifier = generateRandomBase64Url(32);
          state.pkceChallenge = await computePkceS256(state.pkceVerifier);
          document.getElementById('f-verifier').value = state.pkceVerifier;
          document.getElementById('f-challenge').value = state.pkceChallenge;
          state.lifecycle.pkce = `Verifier generado en memoria · Challenge S256 listo (${state.pkceChallenge.slice(0, 12)}...)`;
        } else {
          state.lifecycle.pkce = 'No usado (cliente confidencial protege /token con client_secret)';
        }
        buildAuthorizeUrl();
        state.activeStep = 0;
        renderDiagram();
      };

      const buildAuthorizeUrl = () => {
        const ep = getActiveEndpoints();
        const url = new URL(ep.authorizeUrl);
        url.searchParams.set('response_type', 'code');
        url.searchParams.set('client_id', document.getElementById('inp-client-id').value.trim());
        url.searchParams.set('redirect_uri', document.getElementById('inp-redirect-uri').value.trim());
        url.searchParams.set('scope', document.getElementById('inp-scopes').value.trim());
        const st = document.getElementById('f-state').value.trim();
        if (st) url.searchParams.set('state', st);
        if (isPkce) {
          const ch = document.getElementById('f-challenge').value.trim();
          if (ch) {
            url.searchParams.set('code_challenge', ch);
            url.searchParams.set('code_challenge_method', 'S256');
          }
        }
        document.getElementById('f-auth-url').value = url.toString();
        return url.toString();
      };

      document.getElementById('btn-gen-crypto').addEventListener('click', regenerateCrypto);
      document.getElementById('btn-build-auth-url').addEventListener('click', buildAuthorizeUrl);
      state.refreshAuthorizeUrl = buildAuthorizeUrl;
      document.getElementById('btn-open-auth-url').addEventListener('click', () => {
        const u = buildAuthorizeUrl();
        state.activeStep = 1;
        renderDiagram();
        window.open(u, '_blank', 'noopener=no');
      });
      document.getElementById('btn-copy-auth-url').addEventListener('click', async () => {
        await navigator.clipboard.writeText(buildAuthorizeUrl());
      });

      const doExchange = async ({ corruptVerifier = false, tamperRedirect = false } = {}) => {
        const ep = getActiveEndpoints();
        const code = document.getElementById('f-auth-code').value.trim();
        const returnedState = document.getElementById('f-returned-state').value.trim();
        const expectedState = document.getElementById('f-state').value.trim();
        if (returnedState && expectedState && returnedState !== expectedState) {
          alert('ALERTA CSRF: El state devuelto NO coincide con el state generado localmente.');
        }

        const clientId = document.getElementById('inp-client-id').value.trim();
        const clientSecret = document.getElementById('inp-client-secret').value.trim();
        const redirectUri = tamperRedirect
          ? 'https://evil-attacker.example/steal'
          : document.getElementById('inp-redirect-uri').value.trim();

        const params = new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          redirect_uri: redirectUri,
        });

        const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
        if (!isPkce && clientSecret && useBasicInAuthCode) {
          headers.Authorization = buildBasicAuth(clientId, clientSecret);
        } else {
          params.set('client_id', clientId);
          if (clientSecret) params.set('client_secret', clientSecret);
        }

        if (isPkce) {
          const v = document.getElementById('f-verifier').value.trim();
          params.set('code_verifier', corruptVerifier ? `${v}_TAMPERED` : v);
        }

        state.activeStep = Math.min(3, state.config.flow.diagramSteps.length - 1);
        const result = await executeProxiedRequest({
          method: 'POST',
          url: ep.tokenUrl,
          headers,
          body: params.toString(),
        });
        if (result?.response?.status === 200 && result.response.json?.access_token) {
          applyIssuedTokens(result.response.json);
          state.lifecycle.code = 'Consumido (single-use; reusarlo revoca tokens)';
          state.activeStep = Math.min(4, state.config.flow.diagramSteps.length - 1);
          renderDiagram();
        }
      };

      document.getElementById('btn-exchange-code').addEventListener('click', () => doExchange());
      const corruptBtn = document.getElementById('btn-corrupt-verifier');
      if (corruptBtn) {
        corruptBtn.addEventListener('click', () => doExchange({ corruptVerifier: true }));
      }
      document.getElementById('btn-tamper-redirect').addEventListener('click', () => doExchange({ tamperRedirect: true }));

      regenerateCrypto();
      return;
    }

    if (flow.practiceMode === 'client_credentials') {
      mount.innerHTML = `
        <div class="subcard">
          <h3>Paso A — Autenticación Máquina-a-Máquina (<code>grant_type=client_credentials</code>)</h3>
          <p class="muted small">No existe usuario humano ni navegador ni <code>/authorize</code>. El servicio backend se autentica directamente en <code>POST /token</code> mediante <strong>HTTP Basic Auth</strong> (recomendado en RFC 6749 §2.3.1) o en el cuerpo form-urlencoded.</p>
          <div class="btn-row">
            <button id="btn-m2m-basic" class="btn btn-primary btn-sm" type="button">POST /token (Authorization: Basic)</button>
            <button id="btn-m2m-body" class="btn btn-secondary btn-sm" type="button">POST /token (client_secret en body)</button>
            <button id="btn-m2m-bad" class="btn btn-danger btn-sm" type="button">Experimento: secreto incorrecto (401)</button>
          </div>
        </div>
      `;

      const callM2M = async (methodType) => {
        const ep = getActiveEndpoints();
        const clientId = document.getElementById('inp-client-id').value.trim();
        const secret =
          methodType === 'bad'
            ? 'wrong_secret_for_test'
            : document.getElementById('inp-client-secret').value.trim();
        const scope = document.getElementById('inp-scopes').value.trim();

        const params = new URLSearchParams({ grant_type: 'client_credentials', scope });
        const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
        if (methodType === 'basic' || methodType === 'bad') {
          headers.Authorization = buildBasicAuth(clientId, secret);
        } else {
          params.set('client_id', clientId);
          params.set('client_secret', secret);
        }

        state.activeStep = 0;
        const result = await executeProxiedRequest({
          method: 'POST',
          url: ep.tokenUrl,
          headers,
          body: params.toString(),
        });
        if (result?.response?.status === 200 && result.response.json?.access_token) {
          applyIssuedTokens(result.response.json);
          state.lifecycle.code = 'No aplica (sin authorization_code)';
          state.lifecycle.pkce = 'No aplica (flujo M2M confidencial)';
          state.lifecycle.refresh = 'NO emitido (RFC 6749 §4.4.3: el cliente vuelve a pedir token con sus credenciales)';
          state.activeStep = 1;
          renderDiagram();
        }
      };

      document.getElementById('btn-m2m-basic').addEventListener('click', () => callM2M('basic'));
      document.getElementById('btn-m2m-body').addEventListener('click', () => callM2M('body'));
      document.getElementById('btn-m2m-bad').addEventListener('click', () => callM2M('bad'));
      return;
    }

    if (flow.practiceMode === 'device_code') {
      mount.innerHTML = `
        <div class="subcard">
          <h3>Paso A — Solicitar códigos de dispositivo (<code>POST /device_authorization</code>)</h3>
          <div class="btn-row" style="margin-bottom:.75rem;">
            <button id="btn-device-start" class="btn btn-primary btn-sm" type="button">1. Iniciar Device Authorization</button>
            <button id="btn-device-open" class="btn btn-secondary btn-sm" type="button">2. Abrir verification_uri en otro dispositivo/pestaña</button>
          </div>
          <div class="form-grid">
            <label>
              <span>user_code (para mostrar en pantalla TV/CLI)</span>
              <input id="f-user-code" class="mono-input" type="text" readonly />
            </label>
            <label>
              <span>verification_uri</span>
              <input id="f-verify-uri" class="mono-input" type="text" readonly />
            </label>
            <label>
              <span>device_code (secreto temporal del dispositivo)</span>
              <input id="f-device-code" class="mono-input" type="text" />
            </label>
          </div>
        </div>
        <div class="subcard">
          <h3>Paso B — Polling controlado en <code>POST /token</code></h3>
          <p class="muted small">Prueba hacer clic antes de aprobar (<code>authorization_pending</code>), haz clic dos veces seguidas muy rápido (<code>slow_down</code>) y luego aprueba el <code>user_code</code> para recibir el <code>access_token</code>.</p>
          <div class="btn-row">
            <button id="btn-device-poll" class="btn btn-primary btn-sm" type="button">Ejecutar 1 ciclo de polling</button>
            <button id="btn-device-fast-poll" class="btn btn-warn btn-sm" type="button">Experimento: 2 polls rápidos (provocar slow_down)</button>
          </div>
        </div>
      `;

      document.getElementById('btn-device-start').addEventListener('click', async () => {
        const ep = getActiveEndpoints();
        const params = new URLSearchParams({
          client_id: document.getElementById('inp-client-id').value.trim(),
          scope: document.getElementById('inp-scopes').value.trim(),
        });
        state.activeStep = 0;
        const result = await executeProxiedRequest({
          method: 'POST',
          url: ep.deviceAuthUrl,
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: params.toString(),
        });
        const j = result?.response?.json;
        if (result?.response?.status === 200 && j?.device_code) {
          state.deviceCode = j.device_code;
          state.userCode = j.user_code;
          state.verificationUri = j.verification_uri;
          state.verificationUriComplete = j.verification_uri_complete || j.verification_uri;
          document.getElementById('f-user-code').value = j.user_code || '';
          document.getElementById('f-verify-uri').value = j.verification_uri || '';
          document.getElementById('f-device-code').value = j.device_code || '';
          state.lifecycle.code = `device_code activo · user_code: ${j.user_code}`;
          state.activeStep = 2;
          renderDiagram();
        }
      });

      document.getElementById('btn-device-open').addEventListener('click', () => {
        const target = state.verificationUriComplete || document.getElementById('f-verify-uri').value.trim();
        if (!target) return alert('Primero inicia Device Authorization.');
        state.activeStep = 3;
        renderDiagram();
        window.open(target, '_blank');
      });

      const pollOnce = async () => {
        const ep = getActiveEndpoints();
        const dc = document.getElementById('f-device-code').value.trim();
        const params = new URLSearchParams({
          grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
          device_code: dc,
          client_id: document.getElementById('inp-client-id').value.trim(),
        });
        state.activeStep = 4;
        const result = await executeProxiedRequest({
          method: 'POST',
          url: ep.tokenUrl,
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: params.toString(),
        });
        if (result?.response?.status === 200 && result.response.json?.access_token) {
          applyIssuedTokens(result.response.json);
          state.lifecycle.code = 'device_code canjeado y eliminado';
          state.activeStep = 5;
          renderDiagram();
        }
      };

      document.getElementById('btn-device-poll').addEventListener('click', pollOnce);
      document.getElementById('btn-device-fast-poll').addEventListener('click', async () => {
        await pollOnce();
        await pollOnce();
      });
      return;
    }

    if (flow.practiceMode === 'implicit') {
      mount.innerHTML = `
        <div class="subcard danger-card">
          <h3>Demostración controlada del antipatrón Implicit (<code>response_type=token</code>)</h3>
          <p class="small">Observa cómo el <code>access_token</code> viaja directamente en el fragmento <code>#access_token=...</code> de la redirección <code>302</code>, sin intercambio back-channel, sin PKCE y sin <code>refresh_token</code>.</p>
          <div class="btn-row" style="margin-bottom:.75rem;">
            <button id="btn-imp-gen" class="btn btn-secondary btn-sm" type="button">1. Generar state y URL Implicit</button>
            <button id="btn-imp-open" class="btn btn-danger btn-sm" type="button">2. Abrir /authorize?response_type=token</button>
            <button id="btn-imp-sim-xss" class="btn btn-warn btn-sm" type="button">Experimento: leer token desde window.location / JS</button>
          </div>
          <div class="form-grid">
            <label>
              <span>state</span>
              <input id="f-imp-state" class="mono-input" type="text" />
            </label>
            <label>
              <span>URL Implicit generada</span>
              <input id="f-imp-url" class="mono-input" type="text" readonly />
            </label>
          </div>
        </div>
      `;

      const buildImp = () => {
        const ep = getActiveEndpoints();
        const url = new URL(ep.authorizeUrl);
        url.searchParams.set('response_type', 'token');
        url.searchParams.set('client_id', document.getElementById('inp-client-id').value.trim());
        url.searchParams.set('redirect_uri', document.getElementById('inp-redirect-uri').value.trim());
        url.searchParams.set('scope', document.getElementById('inp-scopes').value.trim());
        url.searchParams.set('state', document.getElementById('f-imp-state').value.trim());
        document.getElementById('f-imp-url').value = url.toString();
        return url.toString();
      };

      const genState = () => {
        state.oauthState = generateRandomBase64Url(12);
        document.getElementById('f-imp-state').value = state.oauthState;
        buildImp();
      };

      document.getElementById('btn-imp-gen').addEventListener('click', genState);
      state.refreshAuthorizeUrl = buildImp;
      document.getElementById('btn-imp-open').addEventListener('click', () => {
        state.activeStep = 1;
        renderDiagram();
        window.open(buildImp(), '_blank');
      });
      document.getElementById('btn-imp-sim-xss').addEventListener('click', () => {
        const leaked = state.accessToken || '(aún no capturado: completa el paso 2 en modo Mock)';
        alert(
          `SIMULACIÓN DE EXPOSICIÓN EN NAVEGADOR:\nCualquier script de terceros o XSS en la página callback puede leer el access_token directo del fragmento URL (#) o storage:\n\n${leaked.slice(0, 80)}...`
        );
      });
      genState();
      return;
    }

    if (flow.practiceMode === 'ropc') {
      mount.innerHTML = `
        <div class="subcard danger-card">
          <h3>Demostración controlada del antipatrón ROPC (<code>grant_type=password</code>)</h3>
          <p class="small">Aquí el cliente recoge directamente <code>username</code> y <code>password</code> del usuario y los reenvía en texto plano dentro del cuerpo HTTP <code>POST /token</code>. Esto rompe el principio fundamental de delegación de OAuth 2.0 y fue eliminado en OAuth 2.1.</p>
          <div class="form-grid">
            <label>
              <span>username (en Mock: ver banner superior)</span>
              <input id="f-ropc-user" type="text" placeholder="usuario de laboratorio" />
            </label>
            <label>
              <span>password (nunca hardcodear credenciales reales)</span>
              <input id="f-ropc-pass" type="password" placeholder="contraseña temporal de prueba" />
            </label>
          </div>
          <div class="btn-row" style="margin-top:.75rem;">
            <button id="btn-ropc-fill-mock" class="btn btn-secondary btn-sm" type="button">Cargar usuario efímero del Mock</button>
            <button id="btn-ropc-send" class="btn btn-danger btn-sm" type="button">POST /token (grant_type=password)</button>
          </div>
        </div>
      `;

      document.getElementById('btn-ropc-fill-mock').addEventListener('click', () => {
        document.getElementById('f-ropc-user').value = state.config.mock.ephemeralDemoUsername;
        document.getElementById('f-ropc-pass').value = state.config.mock.ephemeralDemoPassword;
      });

      document.getElementById('btn-ropc-send').addEventListener('click', async () => {
        const ep = getActiveEndpoints();
        const params = new URLSearchParams({
          grant_type: 'password',
          client_id: document.getElementById('inp-client-id').value.trim(),
          username: document.getElementById('f-ropc-user').value.trim(),
          password: document.getElementById('f-ropc-pass').value,
          scope: document.getElementById('inp-scopes').value.trim(),
        });
        const secret = document.getElementById('inp-client-secret').value.trim();
        if (secret) params.set('client_secret', secret);

        state.activeStep = 1;
        const result = await executeProxiedRequest({
          method: 'POST',
          url: ep.tokenUrl,
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: params.toString(),
        });
        if (result?.response?.status === 200 && result.response.json?.access_token) {
          applyIssuedTokens(result.response.json);
          state.lifecycle.code = 'Omitido (antipatrón: el cliente vio la contraseña)';
          state.activeStep = 2;
          renderDiagram();
        }
      });
    }
  }

  async function executeProxiedRequest({ method, url, headers = {}, body = null }) {
    state.lastCurl = toCurlCommand({ method, url, headers, body });
    document.getElementById('http-curl-out').textContent = state.lastCurl;
    document.getElementById('http-status-line').textContent = `Enviando ${method} ${url} ...`;

    const res = await fetch('/api/proxy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ method, url, headers, body }),
    });
    const data = await res.json();

    if (!res.ok || data.error) {
      document.getElementById('http-status-line').textContent = `ERROR (${res.status}): ${data.message || data.error}`;
      document.getElementById('http-headers-out').textContent = JSON.stringify(headers, null, 2);
      document.getElementById('http-body-out').textContent = JSON.stringify(data, null, 2);
      return null;
    }

    const r = data.response;
    document.getElementById('http-status-line').textContent = `${method} ${url}  →  HTTP ${r.status} ${r.statusText} (${r.elapsedMs} ms)`;
    document.getElementById('http-headers-out').textContent = JSON.stringify(
      { request_headers: data.request.headers, response_headers: r.headers },
      null,
      2
    );
    document.getElementById('http-body-out').textContent = r.json
      ? JSON.stringify(r.json, null, 2)
      : r.rawBody || '(cuerpo vacío)';
    return data;
  }

  function applyIssuedTokens(tokenResponse) {
    if (tokenResponse.access_token) {
      state.accessToken = tokenResponse.access_token;
      state.expiresIn = tokenResponse.expires_in ?? null;
      state.lifecycle.access = `Activo (Bearer · expires_in=${state.expiresIn ?? '?'}s)`;
      document.getElementById('jwt-input').value = state.accessToken;
      decodeAndShowJwt(state.accessToken);
    }
    if (tokenResponse.refresh_token) {
      if (state.refreshToken && state.refreshToken !== tokenResponse.refresh_token) {
        state.previousRefreshToken = state.refreshToken;
      }
      state.refreshToken = tokenResponse.refresh_token;
      state.lifecycle.refresh = state.previousRefreshToken
        ? 'Rotado (nuevo refresh_token activo; anterior invalidado)'
        : 'Activo (listo para renovar tras 401)';
    } else if (state.config.flow.practiceMode === 'implicit' || state.config.flow.practiceMode === 'client_credentials') {
      state.refreshToken = '';
      state.lifecycle.refresh = 'No emitido en este flujo';
    }
    renderTokenState();
    renderLifecycleCards();
  }

  function renderTokenState() {
    const box = document.getElementById('token-state-box');
    const mask = (t) => (t ? `${t.slice(0, 26)}... (${t.length} chars)` : '(vacío)');
    box.innerHTML = `
      <div><strong>access_token:</strong> ${escapeHtml(mask(state.accessToken))}</div>
      <div><strong>refresh_token actual:</strong> ${escapeHtml(mask(state.refreshToken))}</div>
      <div><strong>refresh_token anterior (rotado):</strong> ${escapeHtml(mask(state.previousRefreshToken))}</div>
    `;
  }

  function decodeAndShowJwt(token) {
    const out = document.getElementById('jwt-output');
    const badge = document.getElementById('jwt-exp-badge');
    const decoded = decodeJwtLocal(token);
    if (!decoded.ok) {
      out.textContent = decoded.error;
      badge.className = 'pill pill-warn';
      badge.textContent = decoded.opaque ? 'Token opaco' : 'Inválido';
      return;
    }
    out.textContent = JSON.stringify(
      {
        header: decoded.header,
        payload: decoded.payload,
        signature: decoded.signaturePreview,
      },
      null,
      2
    );
    if (decoded.remainingSeconds !== null) {
      if (decoded.isExpired) {
        badge.className = 'pill pill-danger';
        badge.textContent = `Expirado hace ${Math.abs(decoded.remainingSeconds)}s`;
      } else {
        badge.className = 'pill pill-success';
        badge.textContent = `Válido (${decoded.remainingSeconds}s restantes)`;
      }
    } else {
      badge.className = 'pill pill-info';
      badge.textContent = 'Sin claim exp';
    }
  }

  function handleCallbackPayload(payload) {
    if (!payload) return;
    const qp = payload.query_params || {};
    const fp = payload.fragment_params || {};

    if (qp.code) {
      state.authCode = qp.code;
      const codeInput = document.getElementById('f-auth-code');
      const retStateInput = document.getElementById('f-returned-state');
      if (codeInput) codeInput.value = qp.code;
      if (retStateInput) retStateInput.value = qp.state || '';
      state.lifecycle.code = `Recibido en callback (${qp.code.slice(0, 12)}...) — pendiente de canje`;
      state.activeStep = Math.min(2, state.config.flow.diagramSteps.length - 1);
      renderDiagram();
    }

    if (fp.access_token) {
      applyIssuedTokens({
        access_token: fp.access_token,
        expires_in: fp.expires_in ? Number(fp.expires_in) : null,
      });
      state.lifecycle.access = 'EXPUESTO en fragmento # de la URL (Implicit)';
      state.activeStep = Math.min(2, state.config.flow.diagramSteps.length - 1);
      renderDiagram();
    }
  }

  function checkStoredCallback() {
    const key = `oauth2_lab_callback_${state.config.flow.id}`;
    const raw = localStorage.getItem(key);
    if (!raw) return;
    try {
      const parsed = JSON.parse(raw);
      handleCallbackPayload(parsed);
      localStorage.removeItem(key);
    } catch {
      // ignore
    }
  }

  function wireGlobalHandlers() {
    window.addEventListener('message', (evt) => {
      if (evt.origin !== window.location.origin) return;
      if (evt.data?.type === 'oauth2-lab-callback' && evt.data.flowId === state.config.flow.id) {
        handleCallbackPayload(evt.data.payload);
      }
    });

    document.getElementById('mode-select').addEventListener('change', (e) => {
      state.mode = e.target.value;
      applyModeToInputs();
      if (typeof state.refreshAuthorizeUrl === 'function') state.refreshAuthorizeUrl();
    });

    document.getElementById('btn-toggle-redirect').addEventListener('click', () => {
      const input = document.getElementById('inp-redirect-uri');
      const localCb = state.config.env.localCallbackUri;
      input.value = input.value === localCb ? state.config.env.redirectUri : localCb;
      if (typeof state.refreshAuthorizeUrl === 'function') state.refreshAuthorizeUrl();
    });

    ['inp-auth-server', 'inp-client-id', 'inp-redirect-uri', 'inp-scopes'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) {
        el.addEventListener('input', () => {
          if (typeof state.refreshAuthorizeUrl === 'function') state.refreshAuthorizeUrl();
        });
      }
    });

    document.getElementById('btn-prev-step').addEventListener('click', () => {
      state.activeStep = Math.max(0, state.activeStep - 1);
      renderDiagram();
    });

    document.getElementById('btn-next-step').addEventListener('click', () => {
      state.activeStep = Math.min(state.config.flow.diagramSteps.length - 1, state.activeStep + 1);
      renderDiagram();
    });

    document.getElementById('btn-decode-jwt').addEventListener('click', () => {
      const val = document.getElementById('jwt-input').value.trim();
      state.accessToken = val;
      decodeAndShowJwt(val);
      renderTokenState();
    });

    const callProtected = async (kind, omitToken = false) => {
      const ep = getActiveEndpoints();
      const url = kind === 'profile' ? ep.profileUrl : ep.productsUrl;
      const headers = {};
      if (!omitToken && state.accessToken) {
        headers.Authorization = `Bearer ${state.accessToken}`;
      }
      const result = await executeProxiedRequest({ method: 'GET', url, headers });
      if (result?.response?.status === 401) {
        state.lifecycle.access = 'Rechazado con 401 Unauthorized (expirado o inválido)';
        renderLifecycleCards();
      } else if (result?.response?.status === 200) {
        state.activeStep = state.config.flow.diagramSteps.length - 1;
        renderDiagram();
      }
    };

    document.getElementById('btn-call-profile').addEventListener('click', () => callProtected('profile'));
    document.getElementById('btn-call-products').addEventListener('click', () => callProtected('products'));
    document.getElementById('btn-call-no-token').addEventListener('click', () => callProtected('profile', true));

    document.getElementById('btn-simulate-expire').addEventListener('click', async () => {
      const ep = getActiveEndpoints();
      if (state.mode === 'mock' && state.accessToken) {
        await executeProxiedRequest({
          method: 'POST',
          url: ep.expireUrl,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: state.accessToken }),
        });
        state.lifecycle.access = 'Expirado (simulado en Mock) — llama /api/profile para ver 401';
        renderLifecycleCards();
        await callProtected('profile');
      } else {
        // Contra servidor real: muta temporalmente el token para demostrar un 401 controlado sin afectar la sesión remota
        const original = state.accessToken;
        state.accessToken = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJleHBpcmVkIiwiZXhwIjoxfQ.invalid_sig';
        await callProtected('profile');
        state.accessToken = original;
      }
    });

    const doRefresh = async (tokenToUse) => {
      if (!tokenToUse) {
        return alert('No hay refresh_token disponible en este estado (recuerda que Implicit y Client Credentials no emiten refresh_token).');
      }
      const ep = getActiveEndpoints();
      const params = new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: tokenToUse,
        client_id: document.getElementById('inp-client-id').value.trim(),
      });
      const secret = document.getElementById('inp-client-secret').value.trim();
      if (secret) params.set('client_secret', secret);

      const result = await executeProxiedRequest({
        method: 'POST',
        url: ep.tokenUrl,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: params.toString(),
      });
      if (result?.response?.status === 200 && result.response.json?.access_token) {
        applyIssuedTokens(result.response.json);
      } else if (result?.response?.status === 400) {
        state.lifecycle.refresh = 'Error / Reuso detectado (familia revocada)';
        renderLifecycleCards();
      }
    };

    document.getElementById('btn-refresh-token').addEventListener('click', () => doRefresh(state.refreshToken));
    document.getElementById('btn-reuse-refresh').addEventListener('click', () => {
      if (!state.previousRefreshToken) {
        return alert('Primero ejecuta un refresh exitoso para rotar el token; luego prueba reusar el refresh_token anterior.');
      }
      doRefresh(state.previousRefreshToken);
    });

    document.getElementById('btn-copy-last-curl').addEventListener('click', async () => {
      if (!state.lastCurl) return;
      await navigator.clipboard.writeText(state.lastCurl);
    });

    document.getElementById('btn-reset-practice').addEventListener('click', () => {
      state.accessToken = '';
      state.refreshToken = '';
      state.previousRefreshToken = '';
      state.authCode = '';
      state.deviceCode = '';
      state.lifecycle = {
        code: 'Reiniciado',
        pkce: 'Reiniciado',
        access: 'Sin emitir',
        refresh: 'Sin emitir',
      };
      document.getElementById('jwt-input').value = '';
      document.getElementById('jwt-output').textContent = 'Esperando token...';
      renderTokenState();
      renderLifecycleCards();
    });
  }

  init().catch((err) => {
    document.getElementById('lab-title').textContent = 'Error cargando laboratorio';
    document.getElementById('lab-subtitle').textContent = err.message;
  });
})();
