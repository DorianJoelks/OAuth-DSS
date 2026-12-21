# Guía Práctica: Client Credentials (Máquina a Máquina / M2M)

- **Puerto local del laboratorio:** `http://localhost:3003`
- **Estado OAuth 2.1:** **Vigente** exclusivamente para clientes confidenciales (backend a backend, cron jobs, microservicios).

---

## 1. Resumen Técnico + Analogía

### Analogía
Un camión blindado llega a la bóveda de madrugada: no hay ningún cliente humano aprobando nada. El vehículo presenta sus propias credenciales corporativas (`client_id` + `client_secret`) y recibe un pase temporal (`access_token`) para retirar suministros de una zona autorizada (`scope`).

### ¿Por qué NO emite `refresh_token`?
De acuerdo con **RFC 6749 §4.4.3**, un Authorization Server **no debe emitir `refresh_token`** en Client Credentials:
- El `refresh_token` existe para evitar pedir de nuevo login/consentimiento a un **usuario humano**.
- Aquí no hay usuario humano; el cliente ya posee sus credenciales para solicitar un nuevo `access_token` directamente cuando el anterior expire.

---

## 2. Arranque Rápido

```powershell
cd "Client Credentials"
$env:MOCK_MODE="true"; npm start
# O contra 172.29.81.80 si tu cliente tiene client_secret asignado:
npm start
```
Abre `http://localhost:3003`.

---

## 3. Paso a Paso Manual (Postman + `curl`)

> **Nota:** El cliente público `cli_1e8abd8695bcaafb` (`Grupo 5`) no tiene `client_secret` en el servidor del taller por ser público. Para ejercitar el flujo completo de Client Credentials de inmediato, activa **Mock Mode** (genera un `client_secret` efímero seguro en memoria) o configura un cliente confidencial en `.env`.

### Paso 1 — Solicitar token usando `Authorization: Basic` (recomendado)
```bash
curl -i -X POST "http://localhost:3003/mock/as/token" \
  -u "cli_1e8abd8695bcaafb:<EPHEMERAL_CLIENT_SECRET>" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=client_credentials" \
  --data-urlencode "scope=profile:read products:read"
```

### Paso 2 — Alternativa enviando credenciales en el body
```bash
curl -i -X POST "http://localhost:3003/mock/as/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=client_credentials" \
  --data-urlencode "client_id=cli_1e8abd8695bcaafb" \
  --data-urlencode "client_secret=<EPHEMERAL_CLIENT_SECRET>" \
  --data-urlencode "scope=products:read"
```

### Paso 3 — Consumir Resource Server
```bash
curl -i "http://localhost:3003/mock/rs/api/products" \
  -H "Authorization: Bearer <ACCESS_TOKEN>"
```

---

## 4. Checklist de Auditoría (DevTools / Postman Console)

- [ ] No existe redirección `302` ni paso por `/authorize`.
- [ ] `POST /token` usa `Authorization: Basic` (o `client_secret` en body) con `Content-Type: application/x-www-form-urlencoded`.
- [ ] La respuesta `200 OK` incluye `Cache-Control: no-store` y **NO contiene** `refresh_token`.
- [ ] **Regla roja de DevTools:** si alguna vez ves `grant_type=client_credentials` en la pestaña `Network` de un navegador real en producción, ¡es una fuga crítica de credenciales!

---

## 5. Retos de Seguridad

1. **Secreto inválido:** envía un `client_secret` erróneo → debe responder `401 invalid_client` con `WWW-Authenticate: Basic`.
2. **Mínimo privilegio por servicio:** solicita un token con `scope=profile:read` solamente e intenta leer `/api/products` → debe responder `403 insufficient_scope`.
3. **Expiración `401`:** simula expiración del token y verifica que el patrón correcto de recuperación es re-solicitar `grant_type=client_credentials`, no un `refresh_token`.

---

## 6. Recursos Curados

- [RFC 6749 §4.4 — Client Credentials Grant](https://datatracker.ietf.org/doc/html/rfc6749#section-4.4)
- [RFC 6750 — Bearer Token Usage](https://datatracker.ietf.org/doc/html/rfc6750)
- [RFC 9700 — OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/rfc9700)
- [OAuth 2.1](https://oauth.net/2.1/) · [OAuth 2.0 Simplified](https://www.oauth.com/oauth2-servers/access-tokens/client-credentials/)
