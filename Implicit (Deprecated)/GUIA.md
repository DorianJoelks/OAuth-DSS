# Guía Práctica: Implicit Grant (`DEPRECADO`)

- **Puerto local del laboratorio:** `http://localhost:3005`
- **Estado OAuth 2.1 / RFC 9700:** **Deprecado y eliminado** — usar **Authorization Code + PKCE (`S256`)** (puerto `3002`).

---

## 1. Resumen Técnico + Analogía

### Analogía
En vez de darte un ticket cerrado que canjeas con prueba de identidad, el portero grita el código de la cerradura de tu casa por el pasillo y lo pega en la pizarra de entrada (`#access_token=...` en la URL del navegador). Cualquier script, extensión o persona que mire el historial obtiene la llave lista para usar.

### Por qué es inseguro (`response_type=token`)
1. **Exposición del `access_token` en el fragmento (`#`):** visible en la barra de direcciones, historial del navegador, extensiones, screenshots y código JS de terceros (`window.location.hash`).
2. **Sin autenticación de cliente ni PKCE:** no existe prueba criptográfica que vincule la solicitud con el receptor legítimo.
3. **Vulnerable a inyección de tokens (Token Injection):** el cliente no puede verificar si el token realmente fue emitido para él.
4. **Sin `refresh_token`:** RFC 6749 §4.2.2 prohíbe emitir `refresh_token` en Implicit por el alto riesgo de robo.

---

## 2. Arranque Rápido

```powershell
cd "Implicit (Deprecated)"
$env:MOCK_MODE="true"; npm start
```
Abre `http://localhost:3005`.

---

## 3. Demostración Práctica (Navegador + DevTools)

1. Abre Chrome DevTools (`F12`) → **Network** → activa **Preserve log**.
2. En `http://localhost:3005` (en **Mock Mode** con `http://localhost:3005/callback`), pulsa **Generar state y URL Implicit** y luego **Abrir `/authorize?response_type=token`**.
3. Aprueba el consentimiento en el Mock Authorization Server.
4. Observa la redirección `302 Found`:
   ```text
   Location: http://localhost:3005/callback#access_token=eyJhbGciOiJIUzI1NiIs...&token_type=Bearer&expires_in=120&scope=profile%3Aread+products%3Aread&state=...
   ```
5. En la página de callback verás la alerta roja confirmando que el `access_token` llegó expuesto en `#`.
6. Compara esto con el laboratorio `Authorization Code + PKCE` (`http://localhost:3002`), donde el navegador **jamás** recibe un `access_token` en la URL.

---

## 4. Checklist de Auditoría en Chrome DevTools

- [ ] En **Network** (`Preserve log`): la respuesta `302 Found` muestra el JWT completo en `Location: ...#access_token=...`.
- [ ] En **Console** (en `/callback`): `window.location.hash` devuelve el token completo en texto plano.
- [ ] No existe ninguna petición `POST /token` ni ningún `refresh_token`.
- [ ] **Lección de auditoría:** si durante un pentest o revisión de código encuentras `response_type=token`, repórtalo como hallazgo de seguridad y migra a **Authorization Code + PKCE (`S256`)**.

---

## 5. Reto de Migración a Authorization Code + PKCE

1. Reproduce el flujo Implicit aquí (puerto `3005`) y captura evidencia de `Location: ...#access_token=...` en DevTools.
2. Levanta `Authorization Code + PKCE` (puerto `3002`) y ejecuta el mismo acceso a `/api/profile` y `/api/products`.
3. Compara lado a lado qué aparece en la barra de direcciones y en `Network` en ambos flujos.

---

## 6. Recursos Curados

- [RFC 9700 §2.1.2 — Why Implicit Grant is Deprecated](https://datatracker.ietf.org/doc/html/rfc9700#section-2.1.2)
- [OAuth 2.1 — Removal of Implicit Grant](https://oauth.net/2.1/)
- [RFC 6749 §4.2 — Implicit Grant (Referencia histórica)](https://datatracker.ietf.org/doc/html/rfc6749#section-4.2)
- [OAuth 2.0 Simplified — Is the OAuth 2.0 Implicit Flow Dead?](https://www.oauth.com/oauth2-servers/single-page-apps/)
