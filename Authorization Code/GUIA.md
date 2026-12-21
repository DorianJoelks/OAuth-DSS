# Guía Práctica: Authorization Code (Cliente Confidencial)

- **Puerto local del laboratorio:** `http://localhost:3001`
- **Estado:** Vigente para aplicaciones web con backend seguro (**OAuth 2.1 / RFC 9700** exige añadir además **PKCE**).

---

## 1. Resumen Técnico + Analogía

### Analogía
Un huésped (Resource Owner) autoriza en recepción (Authorization Server) que se entregue un boleto temporal (`authorization_code`) al conserje del hotel (Backend). El conserje acude por una puerta privada (back-channel) con su credencial interna (`client_secret`) para canjear el boleto por la llave de acceso (`access_token`). La llave nunca queda expuesta en el lobby (navegador).

### Controles críticos de este flujo
- **Cliente confidencial vs. público:** solo un backend puede custodiar un `client_secret`. Si tu cliente es público como `cli_1e8abd8695bcaafb` (`Grupo 5`), **debes usar `Authorization Code + PKCE`**.
- **Protección anti-CSRF (`state`):** el cliente genera un token aleatorio ligado a la sesión del usuario y exige igualdad estricta al volver del callback.
- **Validación exacta de `redirect_uri`:** el AS debe comparar `redirect_uri` de forma exacta tanto en `/authorize` como en `POST /token`.

---

## 2. Arranque Rápido

```powershell
cd "Authorization Code"
npm start
# O en simulador local:
$env:MOCK_MODE="true"; npm start
```
Abre `http://localhost:3001`.

---

## 3. Paso a Paso Manual (Navegador + Postman + `curl`)

1. **Genera `state` y construye la URL `/authorize`:**
   ```text
   http://172.29.81.80:8000/authorize?response_type=code&client_id=cli_1e8abd8695bcaafb&redirect_uri=https%3A%2F%2Fwww.tryhackme.com&scope=profile%3Aread%20products%3Aread&state=<STATE>
   ```
   *(Si practicas en Mock Mode, usa `http://localhost:3001/callback` o `https://www.tryhackme.com`.)*
2. **Aprueba en navegador y captura `?code=` y `&state=`:** comprueba que el `state` devuelto sea idéntico al enviado.
3. **Intercambia en back-channel (`POST /token`):**
   ```bash
   curl -i -X POST "http://172.29.81.80:8000/token" \
     -H "Content-Type: application/x-www-form-urlencoded" \
     --data-urlencode "grant_type=authorization_code" \
     --data-urlencode "client_id=cli_1e8abd8695bcaafb" \
     --data-urlencode "code=<AUTH_CODE>" \
     --data-urlencode "redirect_uri=https://www.tryhackme.com"
   ```
   *(Con cliente confidencial añade `-u "<CLIENT_ID>:<CLIENT_SECRET>"` o `--data-urlencode "client_secret=<CLIENT_SECRET>"`.)*
4. **Consume los recursos protegidos:**
   ```bash
   curl -i "http://172.29.81.80:8001/api/profile" -H "Authorization: Bearer <ACCESS_TOKEN>"
   curl -i "http://172.29.81.80:8001/api/products" -H "Authorization: Bearer <ACCESS_TOKEN>"
   ```

---

## 4. Checklist de Chrome DevTools

- [ ] **Network (`Preserve log`):** solo ves `GET /authorize` y `302 Found` con `Location: ...?code=...&state=...`.
- [ ] **No hay tokens en URL:** ni `access_token` ni `refresh_token` aparecen en la barra de direcciones ni en headers del navegador.
- [ ] **No hay `client_secret` en el frontend:** ninguna petición iniciada desde el navegador lleva `client_secret`.
- [ ] **Back-channel (`POST /token` en Postman/Inspector):** incluye `Cache-Control: no-store`.

---

## 5. Retos de Seguridad

1. **Ataque CSRF simulado:** cambia un carácter del `state` recibido en el Paso B y comprueba la alerta CSRF.
2. **Manipulación de `redirect_uri`:** altera `redirect_uri` al enviar `POST /token` → debe fallar con `400 invalid_grant`.
3. **Reuso de `code`:** intenta canjear el mismo `code` dos veces → debe fallar con `400 invalid_grant` y revocar tokens previos.

---

## 6. Recursos Curados

- [RFC 6749 §4.1 — Authorization Code Grant](https://datatracker.ietf.org/doc/html/rfc6749#section-4.1)
- [RFC 9700 — OAuth 2.0 Security Best Current Practice](https://datatracker.ietf.org/doc/html/rfc9700)
- [RFC 6750 — Bearer Token Usage](https://datatracker.ietf.org/doc/html/rfc6750)
- [OAuth 2.1](https://oauth.net/2.1/) · [OAuth 2.0 Simplified](https://www.oauth.com/) · [Postman Docs](https://learning.postman.com/)
