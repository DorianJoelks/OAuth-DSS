# Guía Práctica: Authorization Code + PKCE (`S256`)

- **Puerto local del laboratorio:** `http://localhost:3002`
- **Estado OAuth 2.1:** **Recomendado y obligatorio** para clientes públicos (SPA, móvil, CLI) y recomendado incluso para clientes confidenciales.
- **Cliente de referencia:** `cli_1e8abd8695bcaafb` (**Grupo 5**, cliente público sin `client_secret`).

---

## 1. Resumen Técnico + Analogía

### Analogía
Dejas una maleta en un casillero público sin tener una llave maestra permanente. Antes de entregarla, generas una **clave secreta efímera** (`code_verifier`) en tu cabeza y entregas únicamente su **huella criptográfica irreversible** (`code_challenge = BASE64URL(SHA-256(code_verifier))`). El encargado te entrega un ticket temporal (`authorization_code`). Si alguien te roba el ticket en el camino, **no podrá reclamar la maleta (`access_token`)** porque desconoce el `code_verifier` original.

### Mecánica criptográfica real (RFC 7636)
1. **Generación local del `code_verifier`**: cadena aleatoria de alta entropía de 43 a 128 caracteres del conjunto `[A-Z][a-z][0-9]-._~`.
2. **Derivación del `code_challenge`**:
   `code_challenge = BASE64URL_NO_PADDING(SHA-256(ASCII(code_verifier)))`
   - Sin caracteres `+`, `/` ni relleno `=`.
3. **Separación de canales**:
   - `code_challenge` y `code_challenge_method=S256` viajan en la query de `GET /authorize`.
   - `code_verifier` **nunca** toca la URL; solo viaja en el body `application/x-www-form-urlencoded` de `POST /token`.

---

## 2. Arranque Rápido en `localhost`

```powershell
# Contra el servidor del taller (172.29.81.80)
cd "Authorization Code + PKCE"
npm start

# O en Modo Simulador Local (si 172.29.81.80 no está accesible)
$env:MOCK_MODE="true"; npm start
```

Abre `http://localhost:3002`.

> **Nota sobre `redirect_uri`:** Por defecto el laboratorio usa `https://www.tryhackme.com` (exactamente como está registrado para `Grupo 5`). Si el Authorization Server local permite `http://localhost:3002/callback` (o si usas **Mock Mode**), haz clic en **Usar callback local** en la interfaz para capturar el `?code=` automáticamente.

---

## 3. Paso a Paso Manual (Navegador + Postman + `curl`)

### Paso 1 — Calcular `code_verifier`, `code_challenge` (`S256`) y `state`
- **Desde la UI (`http://localhost:3002`):** pulsa **Generar code_verifier + code_challenge (S256) + state**.
- **Desde Postman:** abre el request `01 - Authorization Code + PKCE → 1. Generar PKCE S256 + state` y revisa la **Postman Console**; el Pre-request Script ya guarda `code_verifier`, `code_challenge` y `state` en el Environment.
- **Desde PowerShell (Node nativo):**
  ```powershell
  node -e "const c=require('crypto'); const v=c.randomBytes(32).toString('base64url'); const ch=c.createHash('sha256').update(v).digest('base64url'); console.log({code_verifier:v, code_challenge:ch, state:c.randomBytes(16).toString('base64url')});"
  ```

### Paso 2 — Autorización en Navegador (`GET /authorize`)
1. Abre Chrome DevTools (`F12`) → pestaña **Network** → activa **Preserve log**.
2. Navega a la URL armada:
   ```text
   http://172.29.81.80:8000/authorize?response_type=code&client_id=cli_1e8abd8695bcaafb&redirect_uri=https%3A%2F%2Fwww.tryhackme.com&scope=profile%3Aread%20products%3Aread&state=<STATE>&code_challenge=<CODE_CHALLENGE>&code_challenge_method=S256
   ```
3. Inicia sesión y aprueba los scopes.
4. Al ser redirigido a `https://www.tryhackme.com/?code=<AUTH_CODE>&state=<STATE>`:
   - Verifica manualmente que el `state` devuelto coincida con el que generaste (protección anti-CSRF).
   - Copia el valor de `code` en la variable `auth_code` de Postman (o pégalo en el Paso B de `http://localhost:3002`).

### Paso 3 — Intercambio `POST /token` (Back-channel)
**Con `curl`:**
```bash
curl -i -X POST "http://172.29.81.80:8000/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "client_id=cli_1e8abd8695bcaafb" \
  --data-urlencode "code=<AUTH_CODE>" \
  --data-urlencode "redirect_uri=https://www.tryhackme.com" \
  --data-urlencode "code_verifier=<CODE_VERIFIER>"
```
En Postman ejecuta `2. Intercambiar auth_code + code_verifier (POST /token)`. El script Post-response guardará automáticamente `access_token` y `refresh_token`.

### Paso 4 — Consumir `/api/profile` y `/api/products`
```bash
curl -i "http://172.29.81.80:8001/api/profile" \
  -H "Authorization: Bearer <ACCESS_TOKEN>"

curl -i "http://172.29.81.80:8001/api/products" \
  -H "Authorization: Bearer <ACCESS_TOKEN>"
```

### Paso 5 — Expiración `401 Unauthorized` y Renovación con `refresh_token`
1. Espera a que expire `access_token` (o pulsa **Simular expiración (401)** en Mock Mode).
2. Observa que `GET /api/profile` responde `401 Unauthorized` con header `WWW-Authenticate: Bearer ...`.
3. Renueva el token:
   ```bash
   curl -i -X POST "http://172.29.81.80:8000/token" \
     -H "Content-Type: application/x-www-form-urlencoded" \
     --data-urlencode "grant_type=refresh_token" \
     --data-urlencode "client_id=cli_1e8abd8695bcaafb" \
     --data-urlencode "refresh_token=<REFRESH_TOKEN>"
   ```

---

## 4. Checklist de Verificación en Chrome DevTools

- [ ] **Network (`Preserve log` activo):** `GET /authorize` muestra `code_challenge` y `code_challenge_method=S256` en *Query String Parameters*.
- [ ] **Redirección `302 Found`:** header `Location` contiene `code=...` y el mismo `state=...`, **sin** ningún `access_token`.
- [ ] **Respuesta `POST /token`:** status `200 OK` y header `Cache-Control: no-store` (y `Pragma: no-cache`).
- [ ] **Llamadas al Resource Server:** header `Authorization: Bearer <jwt>` y nunca el token en query string (`?access_token=...`).
- [ ] **Verificación negativa (qué NO debe verse):**
  - [ ] `code_verifier` **NO** aparece en ninguna URL del historial ni en `GET /authorize`.
  - [ ] `access_token` **NO** aparece en la barra de direcciones (`?` ni `#`).
  - [ ] Ningún `client_secret` viaja desde el navegador.

---

## 5. Retos / Experimentos de Seguridad

1. **Corrupción de `code_verifier`:** cambia un solo carácter de `code_verifier` en `POST /token`. Debe fallar con `400 invalid_grant`.
2. **Replay de `authorization_code`:** intenta volver a canjear el mismo `code` una segunda vez. Debe fallar con `400 invalid_grant` (y en Mock Mode revoca el `access_token` previamente emitido, cumpliendo RFC 6749 §4.1.2).
3. **Manipulación de `redirect_uri`:** envía `redirect_uri=https://evil.example/cb` en `POST /token`. El AS debe rechazarlo.
4. **Mínimo privilegio (Scopes):** solicita un token solo con `scope=profile:read` y luego consulta `GET /api/products`. Debe devolver `403 Forbidden` (`insufficient_scope`).
5. **Detección de reuso de `refresh_token`:** rota el `refresh_token` una vez y luego intenta reutilizar el `refresh_token` viejo. En Mock Mode toda la familia queda revocada.

---

## 6. Recursos Curados

- [RFC 7636 — Proof Key for Code Exchange (PKCE)](https://datatracker.ietf.org/doc/html/rfc7636)
- [RFC 6749 — The OAuth 2.0 Authorization Framework](https://datatracker.ietf.org/doc/html/rfc6749)
- [RFC 6750 — Bearer Token Usage](https://datatracker.ietf.org/doc/html/rfc6750)
- [RFC 9700 — Best Current Practice for OAuth 2.0 Security](https://datatracker.ietf.org/doc/html/rfc9700)
- [OAuth 2.1 Draft Specification](https://oauth.net/2.1/)
- [OAuth 2.0 Simplified — Aaron Parecki](https://www.oauth.com/)
- [Documentación de Scripts en Postman](https://learning.postman.com/docs/tests-and-scripts/write-scripts/intro-to-scripts/)
