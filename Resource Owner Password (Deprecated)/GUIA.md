# Guía Práctica: Resource Owner Password Credentials — ROPC (`DEPRECADO / ELIMINADO EN OAuth 2.1`)

- **Puerto local del laboratorio:** `http://localhost:3006`
- **Estado OAuth 2.1 / RFC 9700:** **Eliminado** — antipatrón de seguridad.

---

## 1. Resumen Técnico + Analogía

### Analogía
OAuth 2.0 nació para delegar acceso **sin compartir contraseñas**. ROPC rompe esa promesa: es como darle tu tarjeta y tu PIN a un tercero para que vaya al cajero por ti. Aunque prometa olvidar el PIN, ya lo tuvo en sus manos y además impide usar verificación biométrica o MFA.

### Por qué OAuth 2.1 lo elimina (RFC 9700 §2.4)
1. **Exposición directa de contraseñas al cliente:** si el cliente tiene un bug de logging, XSS o es comprometido, el atacante obtiene contraseñas maestras.
2. **Incompatible con autenticación moderna:** no soporta MFA interactivo, Passkeys/WebAuthn, SSO federado ni pantallas de consentimiento de scopes.
3. **Condiciona a los usuarios al phishing:** normaliza escribir la contraseña corporativa en formularios fuera del Identity Provider.

---

## 2. Arranque Rápido

```powershell
cd "Resource Owner Password (Deprecated)"
$env:MOCK_MODE="true"; npm start
```
Abre `http://localhost:3006`.

---

## 3. Demostración Práctica (Mock Mode + Postman + `curl`)

1. En `http://localhost:3006` (en **Mock Mode**), observa en el banner superior el usuario y contraseña efímeros generados únicamente en memoria para esta sesión.
2. Pulsa **Cargar usuario efímero del Mock** y luego **POST `/token` (`grant_type=password`)**, o ejecuta:
   ```bash
   curl -i -X POST "http://localhost:3006/mock/as/token" \
     -H "Content-Type: application/x-www-form-urlencoded" \
     --data-urlencode "grant_type=password" \
     --data-urlencode "client_id=cli_1e8abd8695bcaafb" \
     --data-urlencode "username=<EPHEMERAL_USERNAME>" \
     --data-urlencode "password=<EPHEMERAL_PASSWORD>" \
     --data-urlencode "scope=profile:read products:read"
   ```
3. Observa en la respuesta:
   - `Deprecation: true`
   - `X-OAuth-Warning: Resource Owner Password Credentials is removed in OAuth 2.1`
4. Comprueba que la contraseña viajó en claro a través del cliente en el cuerpo HTTP.

---

## 4. Checklist de Auditoría en Chrome DevTools

- [ ] En **Network → Payload:** detecta `grant_type=password` junto a `username` y `password` enviados por el cliente.
- [ ] En **Response Headers:** observa `Deprecation: true` (en Mock) y `Cache-Control: no-store`.
- [ ] **Veredicto de seguridad:** todo hallazgo de `grant_type=password` en una app moderna debe planificarse para migración inmediata.

---

## 5. Reto de Arquitectura y Remediación

Evalúa qué flujo reemplaza a ROPC en cada escenario:
- **App web/móvil/SPA con usuario:** migrar a **`Authorization Code + PKCE` (`S256`)** (puerto `3002`).
- **Servicio backend / script sin usuario:** migrar a **`Client Credentials`** (puerto `3003`).
- **CLI / TV sin navegador:** migrar a **`Device Code` (`RFC 8628`)** (puerto `3004`).

---

## 6. Recursos Curados

- [RFC 9700 §2.4 — Resource Owner Password Credentials Must Not Be Used](https://datatracker.ietf.org/doc/html/rfc9700#section-2.4)
- [OAuth 2.1 — Removal of Password Grant](https://oauth.net/2.1/)
- [RFC 6749 §4.3 — ROPC (Referencia histórica)](https://datatracker.ietf.org/doc/html/rfc6749#section-4.3)
- [OAuth 2.0 Simplified — Password Grant](https://www.oauth.com/oauth2-servers/access-tokens/password-grant/)
