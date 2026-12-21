# OAuth 2.0 Security Workbench — Laboratorio y Herramientas de Examen

Repositorio educativo autocontenido para practicar los **6 flujos de OAuth 2.0** (vigentes y deprecados), con **Panel Principal Web unificado**, **Simulador OAuth 2.0 integrado en el navegador** (funcional en GitHub Pages y offline) y **Centro de Herramientas para Examen** (Generador/Verificador PKCE `S256`, Decodificador/Auditor JWT, Calculadora SHA-256/Base64URL/Basic Auth, Auditor de URLs OAuth, Snippets `curl`/Python/PowerShell/Postman y Referencias Rápidas).

- **Sitio Web en GitHub Pages:** https://dorianjoelks.github.io/OAuth-DSS/
- **Repositorio GitHub:** https://github.com/DorianJoelks/OAuth-DSS

> **Requisitos en local:** Node.js `v18+` (sin `npm install`, cero dependencias externas).

---

## 1. Panel Principal Unificado (Web + Localhost)

### En línea (GitHub Pages)
Abre https://dorianjoelks.github.io/OAuth-DSS/ para navegar mediante tarjetas por los 6 flujos interactivos y usar todas las herramientas de examen sin instalar nada.

### En `localhost` (con proxy local hacia `172.29.81.80:8000` / `:8001`)
```powershell
npm start
# Abre http://localhost:3000
```

---

## 2. Laboratorios Independientes por Carpeta (`3001`–`3006`)

Cada carpeta también puede levantarse de forma independiente con `npm start` (o `$env:MOCK_MODE="true"; npm start` en PowerShell):

| Flujo / Carpeta | Puerto | Estado OAuth 2.1 | Enfoque principal | Guía |
| :--- | :---: | :---: | :--- | :--- |
| [`Authorization Code`](./Authorization%20Code/) | `3001` | Vigente (+ PKCE en 2.1) | Cliente confidencial, back-channel, `state` anti-CSRF, `redirect_uri` exacta | [GUIA.md](./Authorization%20Code/GUIA.md) |
| [`Authorization Code + PKCE`](./Authorization%20Code%20+%20PKCE/) | `3002` | **Recomendado** | Cliente público (`Grupo 5`), `code_verifier` + `code_challenge` (`S256` sin `=`), consumo `/api/*` | [GUIA.md](./Authorization%20Code%20+%20PKCE/GUIA.md) |
| [`Client Credentials`](./Client%20Credentials/) | `3003` | Vigente (M2M) | Máquina-a-máquina sin usuario, `Basic` vs body, sin `refresh_token` | [GUIA.md](./Client%20Credentials/GUIA.md) |
| [`Device Code`](./Device%20Code/) | `3004` | Vigente (RFC 8628) | TV/CLI, `user_code`, `verification_uri`, polling (`authorization_pending`, `slow_down`) | [GUIA.md](./Device%20Code/GUIA.md) |
| [`Implicit (Deprecated)`](./Implicit%20(Deprecated)/) | `3005` | **Deprecado** | Antipatrón `#access_token` en fragmento URL, migración a Code + PKCE | [GUIA.md](./Implicit%20(Deprecated)/GUIA.md) |
| [`Resource Owner Password (Deprecated)`](./Resource%20Owner%20Password%20(Deprecated)/) | `3006` | **Eliminado en 2.1** | Antipatrón `grant_type=password` exponiendo credenciales al cliente | [GUIA.md](./Resource%20Owner%20Password%20(Deprecated)/GUIA.md) |

---

## 3. Herramientas de Examen Incluidas

Accesibles desde la pestaña **Herramientas de Examen** y **Referencias Rápidas** del Panel Principal:

1. **Generador y Verificador PKCE (`S256`):** genera `code_verifier` (43–128 chars), calcula `code_challenge` (`SHA-256` + `Base64URL` sin `=`) y comprueba si un par `(verifier, challenge)` coincide.
2. **Decodificador y Auditor JWT 100% Local:** decodifica header/payload, formatea `iat`/`exp` en hora local y detecta `alg: none`, expiración y scopes.
3. **Calculadora Criptográfica:** `SHA-256` (Base64URL sin `=`, Hex, Base64), `Base64`/`Base64URL` encode-decode, `URL Encode/Decode` y codificador/decodificador `Authorization: Basic`.
4. **Inspector / Auditor de URLs OAuth:** desglosa `?query` y `#fragment` y emite alertas si detecta `code_verifier` en URL, `#access_token`, `response_type=token`, `plain` o ausencia de `state`.
5. **Generador de Snippets:** `curl`, Python 3 (`requests` + `hashlib`), PowerShell (`Invoke-RestMethod`) y scripts de Postman + descarga directa de [`postman/`](./postman/).
6. **Referencias Rápidas con buscador:** parámetros esenciales, códigos HTTP (`200`, `302`, `400`, `401`, `403`), árbol de decisión de flujos y matriz de ataques/mitigaciones.

---

## 4. Parámetros del Taller y Seguridad

- **Authorization Server:** `http://172.29.81.80:8000`
- **Resource Server:** `http://172.29.81.80:8001` (`/api/profile`, `/api/products`)
- **`client_id`:** `cli_1e8abd8695bcaafb` (Cliente público / `Grupo 5`, sin `client_secret` por defecto)
- **`redirect_uri`:** `https://www.tryhackme.com` *(o `http://localhost:<puerto>/callback` en local/Mock)*
- **Scopes:** `profile:read products:read`
- **Higiene:** Cero secretos reales ni tokens activos hardcodeados; usa `.env.example` y variables en Postman.
