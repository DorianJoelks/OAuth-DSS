# Guía Práctica: Device Code (`RFC 8628`)

- **Puerto local del laboratorio:** `http://localhost:3004`
- **Estado OAuth 2.1:** **Vigente** para dispositivos sin navegador o con entrada limitada (Smart TV, consolas, CLI, IoT).

---

## 1. Resumen Técnico + Analogía

### Analogía
Inicias sesión en una app de Smart TV: la TV solicita un código corto (`user_code`) y te indica una URL corta (`verification_uri`). Abres esa URL en tu celular, inicias sesión y apruebas el código; mientras tanto la TV consulta periódicamente (`polling`) al Authorization Server hasta recibir el `access_token`.

### Estados clave de polling (RFC 8628 §3.5)
- `authorization_pending`: el usuario aún no termina la aprobación; sigue esperando `interval` segundos.
- `slow_down`: el dispositivo consultó demasiado rápido; **debe sumar +5 segundos** a su intervalo de espera.
- `access_denied`: el usuario rechazó la vinculación; detener polling.
- `expired_token`: el `device_code` caducó; iniciar un nuevo flujo.

---

## 2. Arranque Rápido

```powershell
cd "Device Code"
$env:MOCK_MODE="true"; npm start
# O contra 172.29.81.80 si el AS del taller expone /device_authorization:
npm start
```
Abre `http://localhost:3004`.

---

## 3. Paso a Paso Manual (Navegador + Postman + `curl`)

### Paso 1 — Solicitar `device_code` y `user_code`
```bash
curl -i -X POST "http://localhost:3004/mock/as/device_authorization" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "client_id=cli_1e8abd8695bcaafb" \
  --data-urlencode "scope=profile:read products:read"
```

### Paso 2 — Probar polling antes de aprobar (`authorization_pending`)
```bash
curl -i -X POST "http://localhost:3004/mock/as/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:device_code" \
  --data-urlencode "device_code=<DEVICE_CODE>" \
  --data-urlencode "client_id=cli_1e8abd8695bcaafb"
```
Verás `400 Bad Request` con `"error": "authorization_pending"`. Si repites inmediatamente en menos de `interval` segundos, verás `"error": "slow_down"`.

### Paso 3 — Aprobar en el dispositivo secundario (`verification_uri`)
Abre `http://localhost:3004/mock/as/device` (o `verification_uri_complete`), ingresa el `user_code` y haz clic en **Autorizar dispositivo**.

### Paso 4 — Repetir polling y consumir APIs protegidas
Vuelve a ejecutar el `POST /token` del Paso 2 → recibirás `200 OK` con `access_token` y `refresh_token`. Luego consume `/api/profile` y `/api/products` con `Authorization: Bearer <ACCESS_TOKEN>`.

---

## 4. Checklist de Verificación en Chrome DevTools

- [ ] En la pestaña de `verification_uri`, solo viaja el `user_code` (nunca `device_code`).
- [ ] En los logs de Postman/Inspector del dispositivo, se ven los estados `400 authorization_pending`, `400 slow_down` (si aceleras) y finalmente `200 OK` con `Cache-Control: no-store`.
- [ ] En `GET /api/profile` y `/api/products`, el token viaja en `Authorization: Bearer`.

---

## 5. Retos de Seguridad

1. **Disparar `slow_down`:** ejecuta dos polls consecutivos sin esperar `interval` y verifica cómo aumenta el intervalo exigido por el AS.
2. **Simular denegación:** crea un nuevo código, pulsa **Denegar** en `/mock/as/device` y confirma `400 access_denied`.
3. **Reflexión sobre phishing de Device Code:** analiza qué ocurre si un atacante envía su propio `verification_uri` y `user_code` por correo a una víctima — ¿qué controles visuales y de MFA ayudan a mitigarlo?

---

## 6. Recursos Curados

- [RFC 8628 — OAuth 2.0 Device Authorization Grant](https://datatracker.ietf.org/doc/html/rfc8628)
- [RFC 6750 — Bearer Token Usage](https://datatracker.ietf.org/doc/html/rfc6750)
- [RFC 9700 — OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/rfc9700)
- [OAuth 2.0 Simplified — Device Flow](https://www.oauth.com/oauth2-servers/device-flow/)
