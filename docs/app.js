(function () {
  'use strict';

  const C = window.OAuthHubCrypto;
  const FLOWS = window.OAUTH_FLOWS;
  const mockEngine = new window.BrowserOAuthMock();

  const isLocalServer = ['localhost', '127.0.0.1'].includes(window.location.hostname);

  const sharedContext = {
    mode: 'browser-mock',
    activeView: 'hub',
    activeFlowId: 'auth-code-pkce',
    codeVerifier: '',
    codeChallenge: '',
    state: '',
    accessToken: '',
    refreshToken: '',
    previousRefreshToken: '',
  };

  let examToolsApi = null;

  function esc(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function toCurl({ method, url, headers = {}, body = null }) {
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

  function switchView(view, subTool = null) {
    sharedContext.activeView = view;
    document.querySelectorAll('.view-section').forEach((s) => s.classList.remove('active'));
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));

    if (view === 'refs' || view === 'hints') {
      document.getElementById('view-tools').classList.add('active');
      document.querySelector(`.nav-btn[data-view="${view}"]`).classList.add('active');
      examToolsApi?.openSubTab(view);
      window.location.hash = view;
      return;
    }

    const sec = document.getElementById(`view-${view}`);
    if (sec) sec.classList.add('active');
    const navBtn = document.querySelector(`.nav-btn[data-view="${view}"]`);
    if (navBtn) navBtn.classList.add('active');

    if (view === 'tools' && subTool) {
      examToolsApi?.openSubTab(subTool);
    }
    if (view === 'hub') window.location.hash = 'hub';
    if (view === 'tools') window.location.hash = subTool ? `tools/${subTool}` : 'tools';
  }

  function renderHubCards() {
    const grid = document.getElementById('flow-cards-grid');
    grid.innerHTML = FLOWS.map((f) => {
      const badgeCls =
        f.statusType === 'recommended'
          ? 'pill-success'
          : f.statusType === 'deprecated'
            ? 'pill-danger'
            : 'pill-info';
      return `
        <article class="flow-card ${f.statusType === 'deprecated' ? 'deprecated-card' : ''}">
          <div class="badge-row">
            <span class="pill ${badgeCls}">${esc(f.statusBadge)}</span>
            <span class="pill pill-muted">Puerto local :${f.port}</span>
          </div>
          <h3>${esc(f.title)}</h3>
          <p class="muted small" style="margin:0;">${esc(f.shortDesc)}</p>
          <div class="card-takeaway"><strong>Clave de examen:</strong> ${esc(f.keyTakeaway)}</div>
          <div class="muted" style="font-size:.76rem;font-family:var(--mono);">${esc(f.rfc)}</div>
          <div class="btn-row" style="margin-top:auto;padding-top:.4rem;">
            <button class="btn ${f.statusType === 'deprecated' ? 'btn-danger' : 'btn-primary'} btn-sm open-flow-btn" data-flow="${f.id}" type="button">
              Abrir laboratorio interactivo →
            </button>
          </div>
        </article>
      `;
    }).join('');

    grid.querySelectorAll('.open-flow-btn').forEach((btn) => {
      btn.addEventListener('click', () => openFlowWorkbench(btn.getAttribute('data-flow')));
    });
  }

  function openModal(html) {
    const backdrop = document.getElementById('mock-modal-backdrop');
    document.getElementById('mock-modal-content').innerHTML = html;
    backdrop.style.display = 'grid';
  }

  function closeModal() {
    document.getElementById('mock-modal-backdrop').style.display = 'none';
  }

  function openFlowWorkbench(flowId) {
    const flow = FLOWS.find((f) => f.id === flowId) || FLOWS[0];
    sharedContext.activeFlowId = flow.id;
    window.location.hash = `flow/${flow.id}`;
    switchView('flow');
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));

    // Pills de cambio rápido entre flujos
    const pills = document.getElementById('flow-switcher-pills');
    pills.innerHTML = FLOWS.map(
      (f) => `<button class="switcher-pill ${f.id === flow.id ? 'active' : ''}" data-fid="${f.id}" type="button">${esc(f.folder)}</button>`
    ).join('');
    pills.querySelectorAll('.switcher-pill').forEach((p) => {
      p.addEventListener('click', () => openFlowWorkbench(p.getAttribute('data-fid')));
    });

    const mount = document.getElementById('flow-workbench-mount');
    const mockMeta = mockEngine.getMeta();
    const isMock = sharedContext.mode === 'browser-mock';
    const localCb = isLocalServer
      ? `${window.location.origin}/callback`
      : `${window.location.origin}${window.location.pathname.replace(/[^/]*$/, '')}callback.html`;

    const flowState = {
      activeStep: 0,
      pkceVerifier: '',
      pkceChallenge: '',
      oauthState: '',
      authCode: '',
      deviceCode: '',
      userCode: '',
      accessToken: '',
      refreshToken: '',
      previousRefreshToken: '',
      lastCurl: '',
      lifecycle: {
        code: 'Pendiente',
        pkce: flow.practiceMode === 'pkce' ? 'Pendiente' : 'No aplica',
        access: 'Sin emitir',
        refresh: 'Sin emitir',
      },
    };

    const statusCls =
      flow.statusType === 'recommended' ? 'pill-success' : flow.statusType === 'deprecated' ? 'pill-danger' : 'pill-info';

    mount.innerHTML = `
      <section class="panel">
        <div class="badge-row" style="margin-bottom:.4rem;">
          <span class="pill ${statusCls}">${esc(flow.statusBadge)}</span>
          <span class="pill pill-muted">${esc(flow.grantTypeLabel)}</span>
          <span class="pill pill-muted">${esc(flow.rfc)}</span>
        </div>
        <h2 style="margin:.2rem 0 .2rem;">${esc(flow.title)}</h2>
        <p class="muted" style="margin:0 0 .9rem;">${esc(flow.shortDesc)}</p>
        ${
          isMock
            ? `<div class="alert alert-info" style="margin-bottom:1rem;">
                <strong>Simulador In-Browser Activo:</strong> Funciona 100% en tu navegador (incluso en GitHub Pages).
                Credenciales efímeras de esta sesión → <code>client_secret</code>: <code>${esc(mockMeta.ephemeralClientSecret)}</code> ·
                Usuario ROPC: <code>${esc(mockMeta.ephemeralUsername)}</code> / <code>${esc(mockMeta.ephemeralPassword)}</code>
              </div>`
            : `<div class="alert alert-warn" style="margin-bottom:1rem;">
                <strong>Modo Servidor del Taller (172.29.81.80):</strong> ${
                  isLocalServer
                    ? 'Proxy local /api/proxy disponible desde localhost para evitar CORS.'
                    : 'Estás en GitHub Pages (HTTPS). Para llamadas directas a 172.29.81.80 sin CORS/Mixed-Content, usa el Simulador Integrado aquí o copia el comando curl/Postman.'
                }
              </div>`
        }

        <div class="grid-2">
          <div class="subcard">
            <h3>Analogía mental</h3>
            <p class="small">${flow.analogyHtml}</p>
            <div class="${flow.statusType === 'deprecated' ? 'callout callout-danger' : 'callout'}">${flow.statusRationaleHtml}</div>
          </div>
          <div class="subcard">
            <h3>Roles OAuth 2.0</h3>
            <ul class="styled-list">${flow.roles.map((r) => `<li><strong>${esc(r.role)}:</strong> ${esc(r.description)}</li>`).join('')}</ul>
          </div>
        </div>

        <div class="subcard" style="margin-top:1rem;">
          <h3>Transporte HTTP (qué viaja y dónde)</h3>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Parámetro</th><th>Ubicación</th><th>Sensibilidad</th><th>Regla</th></tr></thead>
              <tbody>
                ${flow.transportMatrix
                  .map(
                    (m) => `<tr><td><code>${esc(m.param)}</code></td><td>${esc(m.location)}</td><td><span class="pill ${m.sensitive ? 'pill-danger' : 'pill-info'}">${m.sensitive ? 'Alta' : 'Pública'}</span></td><td>${esc(m.note)}</td></tr>`
                  )
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- DIAGRAMA INTERACTIVO -->
      <section class="panel">
        <div class="section-head">
          <h2>Diagrama Visual Interactivo del Flujo</h2>
          <div class="btn-row">
            <button id="fw-prev" class="btn btn-secondary btn-sm" type="button">← Paso anterior</button>
            <button id="fw-next" class="btn btn-primary btn-sm" type="button">Siguiente paso →</button>
          </div>
        </div>
        <div id="fw-svg" class="diagram-box"></div>
        <div id="fw-step-info" class="step-inspector"></div>
        <div id="fw-lifecycle" class="lifecycle-grid"></div>
      </section>

      <!-- PRACTICA GUIADA -->
      <section class="panel">
        <div class="section-head">
          <h2>Práctica Guiada Interactiva</h2>
          <div class="btn-row">
            <button id="fw-toggle-hints" class="btn btn-warn btn-sm" type="button">Ocultar pistas (Modo Autoevaluación)</button>
            <button id="fw-open-jwt-tool" class="btn btn-secondary btn-sm" type="button">Abrir token en Auditor JWT ↗</button>
          </div>
        </div>
        <div id="fw-exam-hint" class="hint-box"></div>
        <details class="subcard" open>
          <summary><strong>Parámetros del flujo (editables)</strong></summary>
          <div class="form-grid" style="margin-top:.75rem;">
            <label><span>Authorization Server</span><input id="fw-as" type="text" value="${isMock ? 'https://mock-as.oauth-dss.local' : 'http://172.29.81.80:8000'}" /></label>
            <label><span>Resource Server</span><input id="fw-rs" type="text" value="${isMock ? 'https://mock-rs.oauth-dss.local' : 'http://172.29.81.80:8001'}" /></label>
            <label><span>client_id</span><input id="fw-cid" type="text" value="cli_1e8abd8695bcaafb" /></label>
            <label><span>client_secret (solo confidencial)</span><input id="fw-csec" type="password" value="${isMock && flow.needsConfidentialSecretInMock ? esc(mockMeta.ephemeralClientSecret) : ''}" placeholder="Vacío para cliente público" /></label>
            <label>
              <span>redirect_uri</span>
              <div class="input-with-btn">
                <input id="fw-redir" type="text" value="${isMock ? esc(localCb) : 'https://www.tryhackme.com'}" />
                <button id="fw-toggle-redir" class="btn btn-secondary btn-sm" type="button">Alternar</button>
              </div>
            </label>
            <label><span>Scopes</span><input id="fw-scopes" type="text" value="profile:read products:read" /></label>
          </div>
        </details>

        <div id="fw-practice-body" class="practice-stack"></div>

        <!-- RS + 401 + Refresh + JWT -->
        <div class="grid-2" style="margin-top:1rem;">
          <div class="subcard">
            <h3>Decodificador JWT Rápido</h3>
            <textarea id="fw-jwt-in" rows="3" placeholder="Aquí aparecerá tu access_token JWT..."></textarea>
            <div class="btn-row" style="margin-top:.5rem;">
              <button id="fw-jwt-btn" class="btn btn-secondary btn-sm" type="button">Decodificar</button>
              <span id="fw-jwt-badge" class="pill pill-muted">Sin token</span>
            </div>
            <pre id="fw-jwt-out" class="code-box small-code" style="margin-top:.6rem;">Esperando token...</pre>
          </div>
          <div class="subcard">
            <h3>Resource Server, Expiración 401 y Refresh Rotation</h3>
            <div class="btn-row">
              <button id="fw-rs-profile" class="btn btn-primary btn-sm" type="button">GET /api/profile</button>
              <button id="fw-rs-products" class="btn btn-primary btn-sm" type="button">GET /api/products</button>
              <button id="fw-rs-notok" class="btn btn-ghost btn-sm" type="button">Sin token (401)</button>
            </div>
            <div class="btn-row" style="margin-top:.55rem;">
              <button id="fw-expire" class="btn btn-warn btn-sm" type="button">Simular expiración (401)</button>
              <button id="fw-refresh" class="btn btn-secondary btn-sm" type="button">POST /token (refresh_token)</button>
              <button id="fw-reuse" class="btn btn-danger btn-sm" type="button">Reusar refresh anterior</button>
            </div>
            <div id="fw-tok-state" class="kv-mini" style="margin-top:.7rem;"></div>
          </div>
        </div>

        <!-- Inspector HTTP -->
        <div class="subcard" style="margin-top:1rem;">
          <div class="section-head">
            <h3>Inspector HTTP en Vivo + comando curl</h3>
            <button id="fw-copy-curl" class="btn btn-secondary btn-sm" type="button">Copiar curl</button>
          </div>
          <div id="fw-http-status" class="http-status-bar">Ejecuta un paso para inspeccionar status, headers y body reales.</div>
          <div class="grid-2" style="margin-top:.7rem;">
            <div>
              <h4 class="mini-title">Headers (Request / Response)</h4>
              <pre id="fw-http-headers" class="code-box small-code">—</pre>
            </div>
            <div>
              <h4 class="mini-title">Body</h4>
              <pre id="fw-http-body" class="code-box small-code">—</pre>
            </div>
          </div>
          <div style="margin-top:.7rem;">
            <h4 class="mini-title">curl equivalente</h4>
            <pre id="fw-http-curl" class="code-box small-code">—</pre>
          </div>
        </div>

        <!-- Experimentos + DevTools -->
        <div class="grid-2" style="margin-top:1rem;">
          <div class="subcard">
            <h3>Experimentos de Seguridad</h3>
            <div class="experiments-grid">
              ${flow.experiments
                .map(
                  (e) => `<div class="experiment-card"><span class="pill pill-warn">${esc(e.tag)}</span><div style="font-weight:700;margin-top:.35rem;">${esc(e.title)}</div><p class="muted small" style="margin:.25rem 0;">${esc(e.steps)}</p><div class="small"><strong>Esperado:</strong> ${esc(e.expected)}</div></div>`
                )
                .join('')}
            </div>
          </div>
          <div class="subcard danger-card">
            <h3>Guía Chrome DevTools</h3>
            <ul class="styled-list">${flow.devtools.tabs.map((t) => `<li>${t}</li>`).join('')}</ul>
            <h4 class="mini-title" style="margin-top:.75rem;">Qué revisar</h4>
            <ul class="styled-list">${flow.devtools.checks.map((c) => `<li>${c}</li>`).join('')}</ul>
            <h4 class="mini-title" style="margin-top:.75rem;color:#fca5a5;">Qué NO debería verse nunca</h4>
            <ul class="styled-list">${flow.devtools.neverSee.map((n) => `<li>${n}</li>`).join('')}</ul>
          </div>
        </div>
      </section>
    `;

    let hintsVisible = true;
    let lastHttpStatus = null;

    function computeNextStepHint() {
      const m = flow.practiceMode;
      if (lastHttpStatus === 401) {
        if (m === 'client_credentials') {
          return {
            stage: 'Recuperación tras 401 Unauthorized',
            next: 'Recibiste 401 (token expirado o credenciales inválidas). Como Client Credentials NO emite refresh_token (RFC 6749 §4.4.3), vuelve a solicitar un token nuevo con POST /token (grant_type=client_credentials).',
            evidence: 'Verifica WWW-Authenticate: Bearer error="invalid_token" (RS) o Basic (AS).',
          };
        }
        if (m === 'implicit') {
          return {
            stage: 'Limitación de Implicit tras 401',
            next: 'El token expiró y NO existe refresh_token en Implicit. En examen explica que esta es otra razón para migrar a Authorization Code + PKCE (S256).',
            evidence: 'Demuestra que no hay refresh_token y que el flujo requiere nueva redirección.',
          };
        }
        return {
          stage: 'Paso siguiente: Renovación tras 401 Unauthorized',
          next: 'El access_token expiró o fue revocado. Pulsa "POST /token (refresh_token)" para obtener un nuevo access_token y un refresh_token rotado; luego reintenta GET /api/profile.',
          evidence: 'Observa que el refresh_token cambia (rotación). Si reusas el anterior, toda la familia se revoca.',
        };
      }

      if (lastHttpStatus === 403) {
        return {
          stage: 'Diagnóstico 403 Forbidden (insufficient_scope)',
          next: 'Tu token SÍ es válido (no es 401), pero le falta el scope requerido por ese endpoint (profile:read para /api/profile o products:read para /api/products). Solicita un nuevo token incluyendo ambos scopes.',
          evidence: 'Diferencia clave de examen: 401 = identidad/token inválido o expirado; 403 = token válido sin permisos suficientes.',
        };
      }

      if (m === 'pkce' || m === 'auth_code') {
        if (!flowState.authCode && !flowState.accessToken) {
          return {
            stage: 'Siguiente paso: Paso A → Autorización en navegador',
            next:
              m === 'pkce'
                ? '1) Genera PKCE S256 + state. 2) Pulsa "2. Abrir Consentimiento (/authorize)". Verifica que en la URL viaje code_challenge + code_challenge_method=S256 y NUNCA code_verifier.'
                : '1) Genera state anti-CSRF. 2) Pulsa "2. Abrir Consentimiento (/authorize)". Verifica que redirect_uri sea exacta y que el AS responda 302 con ?code=...&state=...',
            evidence: 'En DevTools Network (Preserve log): busca 302 Found y Location: ...?code=...&state=...',
          };
        }
        if (flowState.authCode && !flowState.accessToken) {
          return {
            stage: 'Siguiente paso: Paso B → Canjear authorization_code en POST /token',
            next:
              m === 'pkce'
                ? 'Ya tienes el ?code= (y verificaste que state coincide). Ahora pulsa "Intercambiar code en POST /token" para enviar code + code_verifier en el body. También puedes probar "alterar code_verifier" para ver el 400 invalid_grant.'
                : 'Ya tienes el ?code= y el state verificado. Ahora pulsa "Intercambiar code en POST /token" (prueba alternar Basic Auth vs body) para canjear el código en back-channel.',
            evidence: 'Busca HTTP 200 OK y header Cache-Control: no-store. Recuerda: el code es de un solo uso.',
          };
        }
        return {
          stage: 'Siguiente paso: Validar JWT, consumir APIs y probar 401 + Refresh',
          next: 'Ya tienes access_token: 1) Revisa header/payload/exp en el Decodificador JWT. 2) Llama GET /api/profile y GET /api/products. 3) Pulsa "Simular expiración (401)", renueva con refresh_token y prueba "Reusar refresh anterior".',
          evidence: 'Header Authorization: Bearer <token>, 200 en /api/*, 401 tras expiración y rotación de refresh_token.',
        };
      }

      if (m === 'client_credentials') {
        if (!flowState.accessToken) {
          return {
            stage: 'Siguiente paso: Autenticar el servicio en POST /token',
            next: 'En M2M no existe /authorize ni usuario. Pulsa "POST /token (Authorization: Basic)" (método preferido RFC 6749 §2.3.1) y confirma que la respuesta NO incluye refresh_token.',
            evidence: 'HTTP 200 OK, Cache-Control: no-store y ausencia deliberada de refresh_token.',
          };
        }
        return {
          stage: 'Siguiente paso: Consumir API y probar mínimo privilegio',
          next: 'Llama GET /api/profile y GET /api/products. Luego cambia Scopes a "profile:read", pide otro token y llama /api/products para provocar 403 insufficient_scope.',
          evidence: 'El claim sub identifica al servicio (service:cli_...) y nunca se ejecuta este flujo en el navegador en producción.',
        };
      }

      if (m === 'device_code') {
        if (!flowState.deviceCode) {
          return {
            stage: 'Siguiente paso: Paso A → Iniciar Device Authorization',
            next: 'Pulsa "1. Solicitar user_code + device_code" para simular la pantalla del Smart TV o CLI.',
            evidence: 'Respuesta 200 con device_code (privado), user_code (pantalla), verification_uri e interval.',
          };
        }
        if (!flowState.accessToken) {
          return {
            stage: 'Siguiente paso: Probar Polling + Aprobar en verification_uri',
            next: '1) Pulsa "Ejecutar 1 poll" antes de aprobar → verás 400 authorization_pending. 2) Pulsa "2 polls rápidos" → verás 400 slow_down (+5s). 3) Abre "2. Abrir verification_uri", autoriza el user_code y vuelve a pulsar "Ejecutar 1 poll".',
            evidence: 'Secuencia clásica de examen RFC 8628: authorization_pending → slow_down → aprobación → 200 OK.',
          };
        }
        return {
          stage: 'Siguiente paso: Consumir APIs con el token del dispositivo',
          next: 'El dispositivo ya recibió access_token + refresh_token. Consume GET /api/profile y GET /api/products, y prueba la rotación de refresh_token.',
          evidence: 'Authorization: Bearer en /api/profile y /api/products.',
        };
      }

      if (m === 'implicit') {
        if (!flowState.accessToken) {
          return {
            stage: 'Siguiente paso: Demostrar la fuga en fragmento #',
            next: 'Pulsa "Abrir /authorize?response_type=token" y aprueba. Observa cómo el access_token aparece completo tras # en la URL 302 Location, sin pasar por POST /token.',
            evidence: 'Argumentos de examen: expuesto en URL/historial/XSS, sin PKCE, sin refresh_token → migrar a Code + PKCE (S256).',
          };
        }
        return {
          stage: 'Siguiente paso: Auditar exposición y justificar migración a PKCE',
          next: 'Pulsa "Simular lectura XSS desde fragmento #" e intenta pulsar "POST /token (refresh_token)" para comprobar que Implicit no emite refresh_token.',
          evidence: 'En OAuth 2.1 / RFC 9700 response_type=token está eliminado.',
        };
      }

      // ropc
      if (!flowState.accessToken) {
        return {
          stage: 'Siguiente paso: Demostrar el antipatrón grant_type=password',
          next: 'Pulsa "Cargar usuario efímero del simulador" y luego "POST /token (grant_type=password)". Revisa en el Inspector HTTP cómo la contraseña viaja a través del cliente.',
          evidence: 'Observa el header Deprecation: true y explica por qué OAuth 2.1 lo elimina (rompe MFA/Passkeys/SSO y expone claves).',
        };
      }
      return {
        stage: 'Siguiente paso: Remediación OAuth 2.1',
        next: 'Inspecciona el JWT emitido y verifica la matriz de reemplazo: con usuario humano → Authorization Code + PKCE; sin usuario → Client Credentials; TV/CLI → Device Code.',
        evidence: 'En servidores OAuth 2.1 estrictos, grant_type=password responde 400 unsupported_grant_type.',
      };
    }

    function renderExamHint() {
      const box = mount.querySelector('#fw-exam-hint');
      if (!box) return;
      if (!hintsVisible) {
        box.style.display = 'none';
        return;
      }
      box.style.display = 'block';
      const h = computeNextStepHint();
      box.innerHTML = `
        <div class="hint-box-head">
          <span class="hint-step-pill">💡 PISTA DE EXAMEN · ${esc(h.stage)}</span>
          <button id="fw-open-playbook-link" class="btn btn-ghost btn-sm" type="button">Ver Playbook completo ↗</button>
        </div>
        <div class="small" style="color:#f8fafc;"><strong>Qué hacer ahora:</strong> ${esc(h.next)}</div>
        <div class="small muted" style="margin-top:.3rem;"><strong>Evidencia / clave a revisar:</strong> ${esc(h.evidence)}</div>
      `;
      box.querySelector('#fw-open-playbook-link').addEventListener('click', () => switchView('hints'));
    }

    // Helpers internos del flujo
    function renderFlowDiagramAndLifecycle() {
      renderExamHint();
      window.OAuthDiagram.renderFlowDiagram({
        container: mount.querySelector('#fw-svg'),
        actors: flow.diagramActors,
        steps: flow.diagramSteps,
        activeStepIndex: flowState.activeStep,
        onSelectStep: (idx) => {
          flowState.activeStep = idx;
          renderFlowDiagramAndLifecycle();
        },
      });
      const st = flow.diagramSteps[flowState.activeStep];
      mount.querySelector('#fw-step-info').innerHTML = `
        <div class="badge-row" style="margin-bottom:.35rem;">
          <span class="pill ${st.danger ? 'pill-danger' : 'pill-info'}">Paso ${flowState.activeStep + 1} / ${flow.diagramSteps.length}</span>
          <span class="pill pill-muted">${esc(st.channel)}</span>
          ${st.tokenEvent ? `<span class="pill pill-success">${esc(st.tokenEvent)}</span>` : ''}
        </div>
        <strong>${esc(st.label)}</strong>
        <p class="muted small" style="margin:.3rem 0 0;">${esc(st.detail)}</p>
      `;
      const cards = [
        { k: 'authorization_code / device_code', v: flowState.lifecycle.code, cls: flowState.authCode || flowState.deviceCode ? 'active' : '' },
        { k: 'PKCE (S256)', v: flowState.lifecycle.pkce, cls: flowState.pkceChallenge ? 'active' : '' },
        { k: 'access_token (Bearer)', v: flowState.lifecycle.access, cls: flowState.lifecycle.access.includes('401') || flowState.lifecycle.access.includes('Expirado') ? 'expired' : flowState.accessToken ? 'active' : '' },
        { k: 'refresh_token', v: flowState.lifecycle.refresh, cls: flowState.refreshToken ? 'active' : '' },
      ];
      mount.querySelector('#fw-lifecycle').innerHTML = cards
        .map((c) => `<div class="lifecycle-card ${c.cls}"><strong>${esc(c.k)}</strong><div class="muted">${esc(c.v)}</div></div>`)
        .join('');
    }

    function showHttp({ method, url, reqHeaders = {}, body = null, status, statusText, respHeaders = {}, json = null, rawBody = '' }) {
      lastHttpStatus = status;
      flowState.lastCurl = toCurl({ method, url, headers: reqHeaders, body });
      mount.querySelector('#fw-http-status').textContent = `${method} ${url}  →  HTTP ${status} ${statusText}`;
      mount.querySelector('#fw-http-headers').textContent = JSON.stringify({ request_headers: reqHeaders, response_headers: respHeaders }, null, 2);
      mount.querySelector('#fw-http-body').textContent = json ? JSON.stringify(json, null, 2) : rawBody || '(sin cuerpo)';
      mount.querySelector('#fw-http-curl').textContent = flowState.lastCurl;
      renderExamHint();
    }

    function updateJwtPreview(token) {
      mount.querySelector('#fw-jwt-in').value = token || '';
      const res = window.OAuthExamTools.decodeJwtWithAudit(token);
      const badge = mount.querySelector('#fw-jwt-badge');
      if (!res.ok) {
        mount.querySelector('#fw-jwt-out').textContent = res.error;
        badge.className = 'pill pill-warn';
        badge.textContent = res.opaque ? 'Opaco' : 'Sin token';
        return;
      }
      mount.querySelector('#fw-jwt-out').textContent = JSON.stringify({ header: res.header, payload: res.payload, exp: res.expHuman }, null, 2);
      badge.className = res.remaining !== null && res.remaining <= 0 ? 'pill pill-danger' : 'pill pill-success';
      badge.textContent = res.remaining !== null ? (res.remaining <= 0 ? 'Expirado' : `Válido (${res.remaining}s)`) : 'JWT';
    }

    function updateTokenBox() {
      const m = (t) => (t ? `${t.slice(0, 26)}... (${t.length} chars)` : '(vacío)');
      mount.querySelector('#fw-tok-state').innerHTML = `
        <div><strong>access_token:</strong> ${esc(m(flowState.accessToken))}</div>
        <div><strong>refresh_token actual:</strong> ${esc(m(flowState.refreshToken))}</div>
        <div><strong>refresh_token anterior:</strong> ${esc(m(flowState.previousRefreshToken))}</div>
      `;
    }

    function applyTokens(data) {
      if (data.access_token) {
        flowState.accessToken = data.access_token;
        sharedContext.accessToken = data.access_token;
        flowState.lifecycle.access = `Activo (Bearer · expires_in=${data.expires_in || '?'}s)`;
        updateJwtPreview(data.access_token);
        examToolsApi?.syncTokenToJwtTool(data.access_token);
      }
      if (data.refresh_token) {
        if (flowState.refreshToken && flowState.refreshToken !== data.refresh_token) {
          flowState.previousRefreshToken = flowState.refreshToken;
        }
        flowState.refreshToken = data.refresh_token;
        sharedContext.refreshToken = data.refresh_token;
        flowState.lifecycle.refresh = flowState.previousRefreshToken ? 'Rotado (anterior invalidado)' : 'Activo';
      } else if (['client_credentials', 'implicit'].includes(flow.practiceMode)) {
        flowState.refreshToken = '';
        flowState.lifecycle.refresh = 'No emitido en este flujo';
      }
      updateTokenBox();
      renderFlowDiagramAndLifecycle();
    }

    async function callEndpoint({ kind, method, path, headers = {}, body = null }) {
      const asBase = mount.querySelector('#fw-as').value.trim().replace(/\/+$/, '');
      const rsBase = mount.querySelector('#fw-rs').value.trim().replace(/\/+$/, '');
      const url = `${kind === 'as' ? asBase : rsBase}${path}`;

      if (sharedContext.mode === 'browser-mock') {
        let resp;
        if (kind === 'as' && path === '/token') resp = await mockEngine.tokenEndpoint(headers, body);
        else if (kind === 'as' && path === '/device_authorization') resp = await mockEngine.deviceAuthorization(new URLSearchParams(body));
        else if (kind === 'rs') resp = await mockEngine.resourceEndpoint(path, headers);
        showHttp({ method, url, reqHeaders: headers, body, status: resp.status, statusText: resp.statusText, respHeaders: resp.headers, json: resp.json });
        return resp;
      }

      if (!isLocalServer) {
        showHttp({
          method,
          url,
          reqHeaders: headers,
          body,
          status: 0,
          statusText: 'Usa localhost o Simulador Integrado',
          json: {
            info: 'Desde GitHub Pages (HTTPS) el navegador bloquea peticiones directas a http://172.29.81.80 por Mixed Content/CORS. Copia el comando curl generado abajo o cambia el selector superior a "Simulador Integrado".',
          },
        });
        return null;
      }

      const proxyRes = await fetch('/api/proxy', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ method, url, headers, body }),
      });
      const pdata = await proxyRes.json();
      if (!proxyRes.ok || pdata.error) {
        showHttp({ method, url, reqHeaders: headers, body, status: proxyRes.status, statusText: 'Proxy Error', json: pdata });
        return null;
      }
      const r = pdata.response;
      showHttp({ method, url, reqHeaders: headers, body, status: r.status, statusText: r.statusText, respHeaders: r.headers, json: r.json, rawBody: r.rawBody });
      return r;
    }

    // Renderizar práctica específica del flujo
    const pBody = mount.querySelector('#fw-practice-body');
    let refreshAuthUrlFn = null;

    if (flow.practiceMode === 'pkce' || flow.practiceMode === 'auth_code') {
      const isPkce = flow.practiceMode === 'pkce';
      pBody.innerHTML = `
        <div class="subcard">
          <h3>Paso A — ${isPkce ? 'Generar PKCE (S256) + state y abrir /authorize' : 'Generar state anti-CSRF y abrir /authorize'}</h3>
          <div class="btn-row" style="margin-bottom:.7rem;">
            <button id="p-gen" class="btn btn-primary btn-sm" type="button">1. Generar ${isPkce ? 'PKCE S256 + state' : 'state'}</button>
            <button id="p-open" class="btn btn-primary btn-sm" type="button">2. Abrir Consentimiento (/authorize)</button>
            <button id="p-copy-url" class="btn btn-ghost btn-sm" type="button">Copiar URL</button>
          </div>
          <div class="form-grid">
            <label><span>state (anti-CSRF)</span><input id="p-state" class="mono-input" type="text" /></label>
            ${
              isPkce
                ? `<label><span>code_verifier (NUNCA en URL)</span><input id="p-ver" class="mono-input" type="text" /></label>
                   <label><span>code_challenge (S256 sin '=')</span><input id="p-ch" class="mono-input" type="text" readonly /></label>`
                : ''
            }
            <label><span>URL /authorize generada</span><input id="p-url" class="mono-input" type="text" readonly /></label>
          </div>
        </div>
        <div class="subcard">
          <h3>Paso B — Intercambiar <code>authorization_code</code> en <code>POST /token</code></h3>
          <div class="form-grid">
            <label><span>authorization_code recibido</span><input id="p-code" class="mono-input" type="text" placeholder="Se llena al aprobar o pega ?code=..." /></label>
            <label><span>state recibido (validación CSRF)</span><input id="p-ret-state" class="mono-input" type="text" /></label>
          </div>
          <div class="btn-row" style="margin-top:.7rem;">
            <button id="p-exch" class="btn btn-primary btn-sm" type="button">Intercambiar code en POST /token</button>
            ${
              isPkce
                ? `<button id="p-bad-ver" class="btn btn-danger btn-sm" type="button">Experimento: alterar code_verifier (400)</button>`
                : `<button id="p-basic-btn" class="btn btn-secondary btn-sm" type="button">Usar Basic Auth: <span id="p-basic-lbl">NO (body)</span></button>`
            }
            <button id="p-bad-redir" class="btn btn-warn btn-sm" type="button">Experimento: alterar redirect_uri (400)</button>
          </div>
        </div>
      `;

      let useBasic = false;
      const basicBtn = pBody.querySelector('#p-basic-btn');
      if (basicBtn) {
        basicBtn.addEventListener('click', () => {
          useBasic = !useBasic;
          pBody.querySelector('#p-basic-lbl').textContent = useBasic ? 'SÍ (Header Basic)' : 'NO (body)';
        });
      }

      const buildUrl = () => {
        const asBase = mount.querySelector('#fw-as').value.trim().replace(/\/+$/, '');
        const u = new URL(`${asBase}/authorize`);
        u.searchParams.set('response_type', 'code');
        u.searchParams.set('client_id', mount.querySelector('#fw-cid').value.trim());
        u.searchParams.set('redirect_uri', mount.querySelector('#fw-redir').value.trim());
        u.searchParams.set('scope', mount.querySelector('#fw-scopes').value.trim());
        const st = pBody.querySelector('#p-state').value.trim();
        if (st) u.searchParams.set('state', st);
        if (isPkce) {
          const ch = pBody.querySelector('#p-ch').value.trim();
          if (ch) {
            u.searchParams.set('code_challenge', ch);
            u.searchParams.set('code_challenge_method', 'S256');
          }
        }
        pBody.querySelector('#p-url').value = u.toString();
        return u;
      };
      refreshAuthUrlFn = buildUrl;

      const gen = async () => {
        flowState.oauthState = C.randomBase64Url(16);
        pBody.querySelector('#p-state').value = flowState.oauthState;
        if (isPkce) {
          flowState.pkceVerifier = C.randomBase64Url(32);
          flowState.pkceChallenge = await C.sha256Base64Url(flowState.pkceVerifier);
          pBody.querySelector('#p-ver').value = flowState.pkceVerifier;
          pBody.querySelector('#p-ch').value = flowState.pkceChallenge;
          flowState.lifecycle.pkce = `Verifier listo · Challenge S256 (${flowState.pkceChallenge.slice(0, 12)}...)`;
        }
        buildUrl();
        flowState.activeStep = 0;
        renderFlowDiagramAndLifecycle();
      };

      pBody.querySelector('#p-gen').addEventListener('click', gen);
      pBody.querySelector('#p-copy-url').addEventListener('click', () => navigator.clipboard.writeText(buildUrl().toString()));
      pBody.querySelector('#p-open').addEventListener('click', () => {
        const u = buildUrl();
        flowState.activeStep = 1;
        renderFlowDiagramAndLifecycle();

        if (sharedContext.mode !== 'browser-mock') {
          window.open(u.toString(), '_blank');
          return;
        }

        const check = mockEngine.validateAuthorizeParams(u.searchParams);
        if (!check.ok) {
          showHttp({ method: 'GET', url: u.toString(), status: 400, statusText: 'Bad Request', json: { error: check.error, error_description: check.description } });
          return;
        }

        openModal(`
          <span class="pill pill-info">SIMULADOR AUTHORIZATION SERVER</span>
          <h3 style="margin:.6rem 0 .25rem;">Autorizar cliente ${esc(u.searchParams.get('client_id'))}</h3>
          <p class="muted small">Sesión de Resource Owner: <code>${esc(mockMeta.ephemeralUsername)}</code></p>
          <div class="kv-mini" style="margin:.75rem 0;">
            <div><strong>response_type:</strong> ${esc(u.searchParams.get('response_type'))}</div>
            <div><strong>redirect_uri:</strong> ${esc(u.searchParams.get('redirect_uri'))}</div>
            <div><strong>scope:</strong> ${esc(u.searchParams.get('scope'))}</div>
            <div><strong>state:</strong> ${esc(u.searchParams.get('state'))}</div>
            ${isPkce ? `<div><strong>code_challenge (S256):</strong> ${esc(u.searchParams.get('code_challenge'))}</div>` : ''}
          </div>
          <div class="btn-row">
            <button id="m-approve" class="btn btn-primary" type="button">Aprobar y emitir 302 Found</button>
            <button id="m-deny" class="btn btn-secondary" type="button">Denegar</button>
            <button id="m-close" class="btn btn-ghost" type="button">Cancelar</button>
          </div>
        `);

        const resolveDecision = async (dec) => {
          const r = await mockEngine.authorizeDecision(u.searchParams, dec);
          closeModal();
          showHttp({ method: 'GET', url: u.toString(), status: r.status, statusText: r.statusText, respHeaders: r.headers, json: { simulated_302_location: r.redirectUrl, query_params: r.queryParams } });
          if (r.queryParams?.code) {
            flowState.authCode = r.queryParams.code;
            pBody.querySelector('#p-code').value = r.queryParams.code;
            pBody.querySelector('#p-ret-state').value = r.queryParams.state || '';
            flowState.lifecycle.code = `Recibido (${r.queryParams.code.slice(0, 12)}...) — listo para canjear`;
            flowState.activeStep = 2;
            renderFlowDiagramAndLifecycle();
          }
        };

        document.getElementById('m-approve').addEventListener('click', () => resolveDecision('approve'));
        document.getElementById('m-deny').addEventListener('click', () => resolveDecision('deny'));
        document.getElementById('m-close').addEventListener('click', closeModal);
      });

      const exchange = async ({ badVer = false, badRedir = false } = {}) => {
        const retSt = pBody.querySelector('#p-ret-state').value.trim();
        const expSt = pBody.querySelector('#p-state').value.trim();
        if (retSt && expSt && retSt !== expSt) {
          alert('ALERTA CSRF: El state devuelto NO coincide con el state generado.');
        }
        const cid = mount.querySelector('#fw-cid').value.trim();
        const csec = mount.querySelector('#fw-csec').value.trim();
        const params = new URLSearchParams({
          grant_type: 'authorization_code',
          code: pBody.querySelector('#p-code').value.trim(),
          redirect_uri: badRedir ? 'https://evil-attacker.example/steal' : mount.querySelector('#fw-redir').value.trim(),
        });
        const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
        if (!isPkce && csec && useBasic) {
          headers.Authorization = `Basic ${btoa(`${cid}:${csec}`)}`;
        } else {
          params.set('client_id', cid);
          if (csec) params.set('client_secret', csec);
        }
        if (isPkce) {
          const v = pBody.querySelector('#p-ver').value.trim();
          params.set('code_verifier', badVer ? `${v}_TAMPERED` : v);
        }
        flowState.activeStep = 3;
        const r = await callEndpoint({ kind: 'as', method: 'POST', path: '/token', headers, body: params.toString() });
        if (r?.status === 200 && r.json?.access_token) {
          flowState.lifecycle.code = 'Consumido (single-use)';
          applyTokens(r.json);
        }
      };

      pBody.querySelector('#p-exch').addEventListener('click', () => exchange());
      pBody.querySelector('#p-bad-redir').addEventListener('click', () => exchange({ badRedir: true }));
      const badVerBtn = pBody.querySelector('#p-bad-ver');
      if (badVerBtn) badVerBtn.addEventListener('click', () => exchange({ badVer: true }));
      gen();
    } else if (flow.practiceMode === 'client_credentials') {
      pBody.innerHTML = `
        <div class="subcard">
          <h3>Paso A — Solicitar token M2M (<code>grant_type=client_credentials</code>)</h3>
          <div class="btn-row">
            <button id="p-m2m-basic" class="btn btn-primary btn-sm" type="button">POST /token (Authorization: Basic)</button>
            <button id="p-m2m-body" class="btn btn-secondary btn-sm" type="button">POST /token (client_secret en body)</button>
            <button id="p-m2m-bad" class="btn btn-danger btn-sm" type="button">Experimento: secreto inválido (401)</button>
          </div>
        </div>
      `;
      const callM2M = async (kind) => {
        const cid = mount.querySelector('#fw-cid').value.trim();
        const sec = kind === 'bad' ? 'wrong_secret_test' : mount.querySelector('#fw-csec').value.trim();
        const params = new URLSearchParams({ grant_type: 'client_credentials', scope: mount.querySelector('#fw-scopes').value.trim() });
        const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
        if (kind === 'basic' || kind === 'bad') headers.Authorization = `Basic ${btoa(`${cid}:${sec}`)}`;
        else {
          params.set('client_id', cid);
          params.set('client_secret', sec);
        }
        const r = await callEndpoint({ kind: 'as', method: 'POST', path: '/token', headers, body: params.toString() });
        if (r?.status === 200 && r.json?.access_token) {
          flowState.activeStep = 1;
          applyTokens(r.json);
        }
      };
      pBody.querySelector('#p-m2m-basic').addEventListener('click', () => callM2M('basic'));
      pBody.querySelector('#p-m2m-body').addEventListener('click', () => callM2M('body'));
      pBody.querySelector('#p-m2m-bad').addEventListener('click', () => callM2M('bad'));
    } else if (flow.practiceMode === 'device_code') {
      pBody.innerHTML = `
        <div class="subcard">
          <h3>Paso A — Iniciar Device Authorization (<code>POST /device_authorization</code>)</h3>
          <div class="btn-row" style="margin-bottom:.7rem;">
            <button id="p-dev-start" class="btn btn-primary btn-sm" type="button">1. Solicitar user_code + device_code</button>
            <button id="p-dev-verify" class="btn btn-secondary btn-sm" type="button">2. Abrir verification_uri (Aprobar/Denegar)</button>
          </div>
          <div class="form-grid">
            <label><span>user_code (en pantalla TV/CLI)</span><input id="p-uc" class="mono-input" type="text" readonly /></label>
            <label><span>device_code (secreto del dispositivo)</span><input id="p-dc" class="mono-input" type="text" /></label>
          </div>
        </div>
        <div class="subcard">
          <h3>Paso B — Polling en <code>POST /token</code></h3>
          <div class="btn-row">
            <button id="p-dev-poll" class="btn btn-primary btn-sm" type="button">Ejecutar 1 poll</button>
            <button id="p-dev-fast" class="btn btn-warn btn-sm" type="button">Experimento: 2 polls rápidos (slow_down)</button>
          </div>
        </div>
      `;
      pBody.querySelector('#p-dev-start').addEventListener('click', async () => {
        const params = new URLSearchParams({
          client_id: mount.querySelector('#fw-cid').value.trim(),
          scope: mount.querySelector('#fw-scopes').value.trim(),
        });
        const r = await callEndpoint({ kind: 'as', method: 'POST', path: '/device_authorization', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: params.toString() });
        if (r?.status === 200 && r.json?.device_code) {
          flowState.deviceCode = r.json.device_code;
          flowState.userCode = r.json.user_code;
          pBody.querySelector('#p-uc').value = r.json.user_code;
          pBody.querySelector('#p-dc').value = r.json.device_code;
          flowState.lifecycle.code = `device_code activo · user_code: ${r.json.user_code}`;
          flowState.activeStep = 2;
          renderFlowDiagramAndLifecycle();
        }
      });
      pBody.querySelector('#p-dev-verify').addEventListener('click', () => {
        const uc = pBody.querySelector('#p-uc').value.trim();
        if (!uc) return alert('Primero inicia Device Authorization.');
        openModal(`
          <span class="pill pill-info">RFC 8628 — VERIFICACIÓN DE DISPOSITIVO</span>
          <h3 style="margin:.6rem 0 .2rem;">Vincular dispositivo en verification_uri</h3>
          <p class="muted small">Confirma el código mostrado en tu TV o CLI:</p>
          <input id="m-uc-in" class="mono-input" style="font-size:1.3rem;text-align:center;letter-spacing:.15em;margin:.6rem 0;" value="${esc(uc)}" />
          <div class="btn-row">
            <button id="m-dev-ok" class="btn btn-primary" type="button">Autorizar dispositivo</button>
            <button id="m-dev-no" class="btn btn-danger" type="button">Denegar</button>
            <button id="m-dev-cl" class="btn btn-ghost" type="button">Cerrar</button>
          </div>
        `);
        document.getElementById('m-dev-ok').addEventListener('click', () => {
          mockEngine.approveDeviceCode(document.getElementById('m-uc-in').value, 'approve');
          flowState.activeStep = 3;
          renderFlowDiagramAndLifecycle();
          closeModal();
        });
        document.getElementById('m-dev-no').addEventListener('click', () => {
          mockEngine.approveDeviceCode(document.getElementById('m-uc-in').value, 'deny');
          closeModal();
        });
        document.getElementById('m-dev-cl').addEventListener('click', closeModal);
      });
      const poll = async () => {
        const params = new URLSearchParams({
          grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
          device_code: pBody.querySelector('#p-dc').value.trim(),
          client_id: mount.querySelector('#fw-cid').value.trim(),
        });
        flowState.activeStep = 4;
        const r = await callEndpoint({ kind: 'as', method: 'POST', path: '/token', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: params.toString() });
        if (r?.status === 200 && r.json?.access_token) {
          flowState.lifecycle.code = 'device_code canjeado';
          flowState.activeStep = 5;
          applyTokens(r.json);
        }
      };
      pBody.querySelector('#p-dev-poll').addEventListener('click', poll);
      pBody.querySelector('#p-dev-fast').addEventListener('click', async () => {
        await poll();
        await poll();
      });
    } else if (flow.practiceMode === 'implicit') {
      pBody.innerHTML = `
        <div class="subcard danger-card">
          <h3>Demostración controlada del antipatrón Implicit (<code>response_type=token</code>)</h3>
          <div class="btn-row" style="margin-bottom:.7rem;">
            <button id="p-imp-open" class="btn btn-danger btn-sm" type="button">Abrir /authorize?response_type=token</button>
            <button id="p-imp-xss" class="btn btn-warn btn-sm" type="button">Simular lectura XSS desde fragmento #</button>
          </div>
          <input id="p-imp-url" class="mono-input" type="text" readonly />
        </div>
      `;
      const buildImp = () => {
        const asBase = mount.querySelector('#fw-as').value.trim().replace(/\/+$/, '');
        const u = new URL(`${asBase}/authorize`);
        u.searchParams.set('response_type', 'token');
        u.searchParams.set('client_id', mount.querySelector('#fw-cid').value.trim());
        u.searchParams.set('redirect_uri', mount.querySelector('#fw-redir').value.trim());
        u.searchParams.set('scope', mount.querySelector('#fw-scopes').value.trim());
        u.searchParams.set('state', C.randomBase64Url(10));
        pBody.querySelector('#p-imp-url').value = u.toString();
        return u;
      };
      refreshAuthUrlFn = buildImp;
      buildImp();

      pBody.querySelector('#p-imp-open').addEventListener('click', () => {
        const u = buildImp();
        if (sharedContext.mode !== 'browser-mock') return window.open(u.toString(), '_blank');
        openModal(`
          <span class="pill pill-danger">IMPLICIT DEPRECADO — SIMULADOR AS</span>
          <h3 style="margin:.6rem 0 .25rem;">Advertencia: response_type=token</h3>
          <p class="small">Al aprobar, el servidor emitirá un <code>302 Found</code> exponiendo el <code>access_token</code> directamente en <code>#fragment</code> sin <code>refresh_token</code>.</p>
          <div class="btn-row">
            <button id="m-imp-ok" class="btn btn-danger" type="button">Aprobar y observar fuga en #fragment</button>
            <button id="m-imp-cl" class="btn btn-ghost" type="button">Cancelar</button>
          </div>
        `);
        document.getElementById('m-imp-ok').addEventListener('click', async () => {
          const r = await mockEngine.authorizeDecision(u.searchParams, 'approve');
          closeModal();
          showHttp({ method: 'GET', url: u.toString(), status: r.status, statusText: r.statusText, respHeaders: r.headers, json: { exposed_location_url: r.redirectUrl, fragment_params: r.fragmentParams } });
          if (r.fragmentParams?.access_token) {
            flowState.activeStep = 2;
            applyTokens({ access_token: r.fragmentParams.access_token, expires_in: Number(r.fragmentParams.expires_in) });
            flowState.lifecycle.access = 'EXPUESTO en #fragment de la URL (sin refresh_token)';
            renderFlowDiagramAndLifecycle();
          }
        });
        document.getElementById('m-imp-cl').addEventListener('click', closeModal);
      });
      pBody.querySelector('#p-imp-xss').addEventListener('click', () => {
        alert(`EXPOSICIÓN XSS / HISTORIAL:\nCualquier script en la página lee el fragmento #access_token:\n${flowState.accessToken ? flowState.accessToken.slice(0, 75) + '...' : '(ejecuta primero el botón rojo)'}`);
      });
    } else if (flow.practiceMode === 'ropc') {
      pBody.innerHTML = `
        <div class="subcard danger-card">
          <h3>Demostración del antipatrón ROPC (<code>grant_type=password</code>)</h3>
          <div class="form-grid" style="margin-bottom:.7rem;">
            <label><span>username</span><input id="p-u" type="text" placeholder="usuario temporal" /></label>
            <label><span>password (enviada por el cliente — antipatrón)</span><input id="p-p" type="password" placeholder="contraseña temporal" /></label>
          </div>
          <div class="btn-row">
            <button id="p-fill" class="btn btn-secondary btn-sm" type="button">Cargar usuario efímero del simulador</button>
            <button id="p-send" class="btn btn-danger btn-sm" type="button">POST /token (grant_type=password)</button>
          </div>
        </div>
      `;
      pBody.querySelector('#p-fill').addEventListener('click', () => {
        pBody.querySelector('#p-u').value = mockMeta.ephemeralUsername;
        pBody.querySelector('#p-p').value = mockMeta.ephemeralPassword;
      });
      pBody.querySelector('#p-send').addEventListener('click', async () => {
        const params = new URLSearchParams({
          grant_type: 'password',
          client_id: mount.querySelector('#fw-cid').value.trim(),
          username: pBody.querySelector('#p-u').value.trim(),
          password: pBody.querySelector('#p-p').value,
          scope: mount.querySelector('#fw-scopes').value.trim(),
        });
        const r = await callEndpoint({ kind: 'as', method: 'POST', path: '/token', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: params.toString() });
        if (r?.status === 200 && r.json?.access_token) {
          flowState.activeStep = 2;
          applyTokens(r.json);
        }
      });
    }

    // Handlers globales del workbench
    mount.querySelector('#fw-prev').addEventListener('click', () => {
      flowState.activeStep = Math.max(0, flowState.activeStep - 1);
      renderFlowDiagramAndLifecycle();
    });
    mount.querySelector('#fw-next').addEventListener('click', () => {
      flowState.activeStep = Math.min(flow.diagramSteps.length - 1, flowState.activeStep + 1);
      renderFlowDiagramAndLifecycle();
    });
    mount.querySelector('#fw-toggle-redir').addEventListener('click', () => {
      const inp = mount.querySelector('#fw-redir');
      inp.value = inp.value === localCb ? 'https://www.tryhackme.com' : localCb;
      if (refreshAuthUrlFn) refreshAuthUrlFn();
    });
    ['#fw-as', '#fw-cid', '#fw-redir', '#fw-scopes'].forEach((s) => {
      mount.querySelector(s).addEventListener('input', () => {
        if (refreshAuthUrlFn) refreshAuthUrlFn();
      });
    });

    mount.querySelector('#fw-jwt-btn').addEventListener('click', () => {
      flowState.accessToken = mount.querySelector('#fw-jwt-in').value.trim();
      updateJwtPreview(flowState.accessToken);
      updateTokenBox();
    });
    mount.querySelector('#fw-toggle-hints').addEventListener('click', (e) => {
      hintsVisible = !hintsVisible;
      e.target.textContent = hintsVisible ? 'Ocultar pistas (Modo Autoevaluación)' : 'Mostrar pistas de examen';
      renderExamHint();
    });
    mount.querySelector('#fw-open-jwt-tool').addEventListener('click', () => {
      examToolsApi?.syncTokenToJwtTool(flowState.accessToken);
      switchView('tools', 'jwt');
    });

    const callRs = async (ep, omit = false) => {
      const headers = !omit && flowState.accessToken ? { Authorization: `Bearer ${flowState.accessToken}` } : {};
      const r = await callEndpoint({ kind: 'rs', method: 'GET', path: ep, headers });
      if (r?.status === 401) {
        flowState.lifecycle.access = 'Rechazado 401 Unauthorized (expirado/inválido)';
        renderFlowDiagramAndLifecycle();
      } else if (r?.status === 200) {
        flowState.activeStep = flow.diagramSteps.length - 1;
        renderFlowDiagramAndLifecycle();
      }
    };
    mount.querySelector('#fw-rs-profile').addEventListener('click', () => callRs('/api/profile'));
    mount.querySelector('#fw-rs-products').addEventListener('click', () => callRs('/api/products'));
    mount.querySelector('#fw-rs-notok').addEventListener('click', () => callRs('/api/profile', true));

    mount.querySelector('#fw-expire').addEventListener('click', async () => {
      if (sharedContext.mode === 'browser-mock' && flowState.accessToken) {
        await mockEngine.expireToken(flowState.accessToken);
        flowState.lifecycle.access = 'Expirado (simulado) — probando /api/profile...';
        renderFlowDiagramAndLifecycle();
        await callRs('/api/profile');
      } else {
        const orig = flowState.accessToken;
        flowState.accessToken = 'eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjF9.invalid';
        await callRs('/api/profile');
        flowState.accessToken = orig;
      }
    });

    const doRefresh = async (rt) => {
      if (!rt) return alert('No hay refresh_token disponible (recuerda: Client Credentials e Implicit no emiten refresh_token).');
      const params = new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: mount.querySelector('#fw-cid').value.trim(),
        refresh_token: rt,
      });
      const r = await callEndpoint({ kind: 'as', method: 'POST', path: '/token', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: params.toString() });
      if (r?.status === 200 && r.json?.access_token) applyTokens(r.json);
      else if (r?.status === 400) {
        flowState.lifecycle.refresh = 'Reuso detectado / Familia revocada';
        renderFlowDiagramAndLifecycle();
      }
    };
    mount.querySelector('#fw-refresh').addEventListener('click', () => doRefresh(flowState.refreshToken));
    mount.querySelector('#fw-reuse').addEventListener('click', () => {
      if (!flowState.previousRefreshToken) return alert('Primero renueva una vez para rotar el token; luego prueba reusar el anterior.');
      doRefresh(flowState.previousRefreshToken);
    });
    mount.querySelector('#fw-copy-curl').addEventListener('click', () => {
      if (flowState.lastCurl) navigator.clipboard.writeText(flowState.lastCurl);
    });

    updateTokenBox();
    renderFlowDiagramAndLifecycle();
  }

  function init() {
    renderHubCards();
    examToolsApi = window.OAuthExamTools.renderExamTools(document.getElementById('exam-tools-mount'), sharedContext);

    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.getAttribute('data-view')));
    });

    document.getElementById('hero-open-pkce').addEventListener('click', () => openFlowWorkbench('auth-code-pkce'));
    document.getElementById('hero-open-tools').addEventListener('click', () => switchView('tools', 'pkce'));
    document.getElementById('btn-back-hub').addEventListener('click', () => switchView('hub'));

    document.querySelectorAll('.quick-tool-card').forEach((card) => {
      card.addEventListener('click', () => switchView('tools', card.getAttribute('data-open-tool')));
    });

    document.getElementById('global-mode').addEventListener('change', (e) => {
      sharedContext.mode = e.target.value;
      const badge = document.getElementById('runtime-badge');
      const hint = document.getElementById('mode-hint');
      if (sharedContext.mode === 'browser-mock') {
        badge.className = 'pill pill-success';
        badge.textContent = 'Simulador In-Browser Activo';
        hint.textContent = '100% funcional sin servidor externo · HS256 Web Crypto';
      } else {
        badge.className = 'pill pill-warn';
        badge.textContent = 'Modo Servidor Taller (172.29.81.80)';
        hint.textContent = isLocalServer
          ? 'Conectado vía proxy local /api/proxy en localhost'
          : 'Desde GitHub Pages usa curl/Postman o ejecuta npm start en local';
      }
      if (sharedContext.activeView === 'flow') {
        openFlowWorkbench(sharedContext.activeFlowId);
      }
    });

    // Deep linking vía hash (#flow/auth-code-pkce, #tools/jwt, #refs)
    const hash = window.location.hash.replace(/^#/, '');
    if (hash.startsWith('flow/')) {
      openFlowWorkbench(hash.slice(5));
    } else if (hash === 'refs' || hash === 'hints') {
      switchView(hash);
    } else if (hash.startsWith('tools')) {
      const sub = hash.split('/')[1] || 'pkce';
      switchView('tools', sub);
    }
  }

  init();
})();
