# Guía del Taller: OAuth 2.0 (Authorization Code + PKCE) y Bearer Tokens

Esta guía documenta los conceptos fundamentales y el procedimiento paso a paso realizado en el taller para implementar el flujo **Authorization Code con PKCE (RFC 7636)** en un cliente público, consumir APIs protegidas mediante **Bearer Tokens (RFC 6750)** y gestionar la renovación de sesiones con **Refresh Tokens**.

---

## 1. Fundamentos Teóricos

### ¿Qué es OAuth 2.0?
Es un protocolo abierto de **autorización** que permite que una aplicación acceda a recursos protegidos en nombre de un usuario **sin necesidad de compartir su contraseña**. En su lugar, utiliza credenciales temporales llamadas **tokens**.

### Roles principales
1. **Resource Owner (Usuario):** Dueño de la cuenta y los datos (en el taller, el usuario `dorian.alban@epn.edu.ec`).
2. **Client (Aplicación cliente):** La app que solicita acceso (`Grupo 5`, con `client_id: cli_1e8abd8695bcaafb`). Al ser un cliente **`public`**, no puede almacenar un `client_secret` de forma segura, por lo que exige **PKCE**.
3. **Authorization Server:** Valida la identidad del usuario, solicita consentimiento y emite códigos y tokens (`http://172.29.81.80:8000`).
4. **Resource Server:** Aloja las APIs protegidas y valida el token en cada petición (`http://172.29.81.80:8001`).

### Bearer Tokens (RFC 6750)
Un *Bearer Token* funciona bajo el principio de **"quien lo porta, tiene acceso"**. Se envía en la cabecera HTTP `Authorization`:
```http
Authorization: Bearer <access_token>
```
* **Reglas clave:** Viajar siempre por HTTPS en producción, tener vida corta (minutos/horas) y nunca enviarse en la URL.
* **Errores estándar:** `401 Unauthorized` (token expirado/inválido) y `403 Forbidden` (permisos/`scopes` insuficientes).

### Refresh Tokens
Credencial de mayor duración que permite solicitar un nuevo `access_token` en el endpoint `/token` sin que el usuario vuelva a iniciar sesión. En implementaciones modernas (OAuth 2.1) se recomienda **Refresh Token Rotation**, que invalida el *refresh token* anterior en cada uso y detecta posibles robos.

---

## 2. Parámetros del Entorno de Laboratorio

| Parámetro | Valor |
| :--- | :--- |
| **Authorization Server** | `http://172.29.81.80:8000` |
| **Resource Server** | `http://172.29.81.80:8001` |
| **Endpoints protegidos** | `/api/profile` y `/api/products` |
| **Client ID** | `cli_1e8abd8695bcaafb` |
| **Client Type** | `public` (`client_secret` vacío) |
| **App Name** | `Grupo 5` |
| **Redirect URI registrada** | `https://www.tryhackme.com` |
| **Allowed Scopes** | `profile:read`, `products:read` |
| **Usuario de prueba** | `dorian.alban@epn.edu.ec` |

> **Nota de seguridad:** En entornos reales nunca se deben subir contraseñas, hashes ni tokens activos a repositorios o documentos públicos.

---

## 3. Procedimiento Realizado Paso a Paso

### Paso 1: Generación de PKCE (`code_verifier` y `code_challenge`)
Para proteger el intercambio del código en un cliente público se generan dos valores criptográficos:
1. **`code_verifier`**: Cadena aleatoria URL-safe de entre 43 y 128 caracteres. Se guarda localmente y **nunca** se envía en la URL del navegador.
2. **`code_challenge`**: Hash `SHA-256` del `code_verifier`, codificado en **Base64URL sin padding (`=`)**.
3. **`state`** *(recomendado)*: Cadena aleatoria para prevenir ataques CSRF.

Ejemplo de valor generado en el taller:
* `code_challenge`: `cndFbZ_AYHplJNPB2wLN-fOxJZ4m6lZkXdNY8obtCCE`
* `code_challenge_method`: `S256`

---

### Paso 2: Solicitud de Autorización (Navegador)
Se abrió la siguiente URL en el navegador apuntando al endpoint `/authorize` del Authorization Server (`:8000`):

```text
http://172.29.81.80:8000/authorize?response_type=code&client_id=cli_1e8abd8695bcaafb&redirect_uri=https://www.tryhackme.com&scope=profile:read%20products:read&code_challenge=cndFbZ_AYHplJNPB2wLN-fOxJZ4m6lZkXdNY8obtCCE&code_challenge_method=S256
```

**Qué ocurrió:**
1. El servidor presentó el formulario de inicio de sesión.
2. Se autenticó con el usuario (`dorian.alban@epn.edu.ec`) y su credencial correspondiente.
3. Tras aprobar el consentimiento, el servidor redirigió el navegador a la `redirect_uri` configurada adjuntando el código temporal:
   ```text
   https://tryhackme.com/?code=ac_C9qhEyto2Cs17sqDxIBYxrmhVX5aWNs7&state=
   ```
4. Se extrajo el parámetro **`code`** (`ac_C9qhEyto2Cs17sqDxIBYxrmhVX5aWNs7`).

---

### Paso 3: Canje del Código por el Access Token (`POST /token`)
Con el `code` obtenido y el `code_verifier` original, se realiza una petición `POST` directa al servidor de autorización usando `application/x-www-form-urlencoded`:

```bash
curl -X POST http://172.29.81.80:8000/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=authorization_code" \
  -d "client_id=cli_1e8abd8695bcaafb" \
  -d "code=ac_C9qhEyto2Cs17sqDxIBYxrmhVX5aWNs7" \
  -d "redirect_uri=https://www.tryhackme.com" \
  -d "code_verifier=TU_CODE_VERIFIER_ORIGINAL"
```

**Validaciones internas del servidor:**
* Verifica que el `code` sea válido, no haya expirado y no se haya usado antes.
* Comprueba que `client_id` y `redirect_uri` coincidan exactamente con el Paso 2.
* Calcula `SHA256(code_verifier)` en Base64URL y confirma que sea idéntico al `code_challenge` enviado inicialmente.
* Si todo coincide, responde con un JSON que contiene `access_token`, `token_type` (`Bearer`), `expires_in` y, opcionalmente, `refresh_token`.

---

### Paso 4: Consumo del Resource Server (`:8001`)
Usando el `access_token` recibido como **Bearer Token** en la cabecera `Authorization`, se consultan los recursos protegidos:

```bash
# Consultar perfil (requiere scope profile:read)
curl -X GET http://172.29.81.80:8001/api/profile \
  -H "Authorization: Bearer TU_ACCESS_TOKEN"

# Consultar productos (requiere scope products:read)
curl -X GET http://172.29.81.80:8001/api/products \
  -H "Authorization: Bearer TU_ACCESS_TOKEN"
```

---

### Paso 5: Renovación con Refresh Token (Opcional)
Cuando el `access_token` caduca y el Resource Server devuelve `401 Unauthorized`, el cliente solicita uno nuevo sin pedir credenciales al usuario:

```bash
curl -X POST http://172.29.81.80:8000/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=refresh_token" \
  -d "client_id=cli_1e8abd8695bcaafb" \
  -d "refresh_token=TU_REFRESH_TOKEN"
```

---

## 4. Script de Referencia en Python

Script para automatizar la generación de PKCE, el canje del código y la prueba de ambos endpoints (requiere `pip install requests`):

```python
import base64
import hashlib
import secrets
import urllib.parse
import requests

AUTH_SERVER = "http://172.29.81.80:8000"
RESOURCE_SERVER = "http://172.29.81.80:8001"
CLIENT_ID = "cli_1e8abd8695bcaafb"
REDIRECT_URI = "https://www.tryhackme.com"
SCOPES = "profile:read products:read"

# 1. Generar PKCE y state
code_verifier = secrets.token_urlsafe(64)
digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
state = secrets.token_urlsafe(16)

# 2. Construir URL de autorización
params = {
    "response_type": "code",
    "client_id": CLIENT_ID,
    "redirect_uri": REDIRECT_URI,
    "scope": SCOPES,
    "state": state,
    "code_challenge": code_challenge,
    "code_challenge_method": "S256",
}
print("Abre en el navegador:\n", f"{AUTH_SERVER}/authorize?{urllib.parse.urlencode(params)}\n")

raw = input("Pega la URL de redirección o el code: ").strip()
if raw.startswith("http"):
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(raw).query)
    auth_code = qs["code"][0]
else:
    auth_code = raw

# 3. Canjear code por tokens
token_resp = requests.post(
    f"{AUTH_SERVER}/token",
    data={
        "grant_type": "authorization_code",
        "client_id": CLIENT_ID,
        "code": auth_code,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": code_verifier,
    },
    timeout=10,
)
token_resp.raise_for_status()
access_token = token_resp.json()["access_token"]

# 4. Consumir APIs protegidas
headers = {"Authorization": f"Bearer {access_token}"}
for ep in ["/api/profile", "/api/products"]:
    r = requests.get(f"{RESOURCE_SERVER}{ep}", headers=headers, timeout=10)
    print(f"GET {ep} -> {r.status_code}\n{r.text}\n")
```

---

## 5. Observaciones y Errores Comunes Detectados

* **Coincidencia exacta de `redirect_uri`:** Aunque TryHackMe redirige visualmente de `https://www.tryhackme.com` a `https://tryhackme.com`, en la petición `POST /token` siempre se debe enviar `https://www.tryhackme.com` exactamente igual que en `/authorize` para evitar `redirect_uri_mismatch`.
* **Formato de `scopes`:** Los scopes se separan por espacios (`%20` en URL). Hay que evitar espacios internos accidentales (por ejemplo, usar `products:read` y no `products: read`).
* **Tiempo de vida del `code`:** El código `ac_...` es de **un solo uso** y caduca rápido. Si falla con `invalid_grant`, se debe generar un nuevo código desde `/authorize`.
* **Uso de `state`:** Aunque el servidor permita dejar `state` vacío, incluir un valor aleatorio y validarlo al volver protege contra ataques CSRF.