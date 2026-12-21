# Guía de Flujos (Grant Types) de OAuth 2.0

OAuth 2.0 es el protocolo estándar de la industria para la **autorización delegada**, definido formalmente en la especificación **RFC 6749** y desarrollado dentro del grupo de trabajo *IETF OAuth Working Group*. Su propósito central es resolver un problema crítico de seguridad en las aplicaciones modernas: permitir que una aplicación externa acceda a recursos protegidos en nombre de un usuario **sin que este tenga que compartir su contraseña**. En lugar de exponer las credenciales originales, el protocolo emite credenciales temporales con permisos acotados denominadas **tokens**.

Para adaptarse a entornos tan diversos como servidores web, aplicaciones móviles, aplicaciones de una sola página (*Single-Page Apps* o SPA), herramientas de línea de comandos y dispositivos de sala sin teclado, OAuth 2.0 define distintos mecanismos para obtener esos tokens, conocidos como **flujos** o ***grant types***. Esta guía explica los fundamentos arquitectónicos que gobiernan el protocolo, detalla cómo opera cada flujo —distinguiendo los estándares vigentes de aquellos que han sido deprecados rumbo a **OAuth 2.1**— y examina el ciclo de vida, la inspección y la renovación de los tokens resultantes.

---

## 1. Fundamentos de OAuth 2.0: Roles y Tipos de Cliente

Antes de analizar cada flujo por separado, es indispensable comprender quiénes intervienen en el intercambio de autorización y por qué la capacidad de una aplicación para guardar un secreto determina qué flujo debe utilizar.

Según la especificación **RFC 6749**, todo intercambio en OAuth 2.0 articula cuatro roles claramente diferenciados. Esta separación de responsabilidades garantiza que las credenciales del usuario permanezcan aisladas de la aplicación que solicita el acceso y que el servidor que aloja los datos no necesite conocer múltiples métodos de autenticación.

1. **Resource Owner (Propietario del recurso):** Es el usuario final dueño de la cuenta y de los datos protegidos, quien tiene la capacidad de conceder o denegar el acceso a ellos.
2. **Client (Aplicación cliente):** Es la aplicación (web, móvil, de escritorio o servicio backend) que solicita acceso a los recursos protegidos en nombre del propietario del recurso o en su propio nombre.
3. **Authorization Server (Servidor de autorización):** Es el servidor encargado de autenticar la identidad del usuario, presentar la solicitud de consentimiento y emitir los códigos de autorización y los tokens de acceso tras validar la petición.
4. **Resource Server (Servidor de recursos):** Es el servidor que aloja las APIs o datos protegidos y valida la vigencia y permisos del token recibido en cada petición antes de entregar la información.

La elección del flujo correcto depende directamente de la clasificación del cliente. La sección 2.1 de **RFC 6749** establece dos tipos de clientes según su capacidad para mantener la confidencialidad de sus credenciales (`client_secret`) frente al servidor de autorización, tal como se resume en la siguiente tabla comparativa.

| Tipo de Cliente | Capacidad para Guardar Secretos | Entornos Típicos | Implicación de Seguridad |
| :--- | :--- | :--- | :--- |
| **Confidential (Confidencial)** | Puede mantener su `client_secret` seguro en un entorno controlado. | Aplicaciones web ejecutadas en un servidor backend con acceso restringido. | Puede autenticarse directamente ante el servidor de autorización mediante sus credenciales de cliente. |
| **Public (Público)** | Incapaz de mantener secretos de forma confidencial porque su código se ejecuta en el dispositivo del usuario. | Aplicaciones móviles nativas, aplicaciones de escritorio y aplicaciones web en el navegador (SPA). | No debe almacenar un `client_secret`; exige mecanismos adicionales como **PKCE** para proteger el intercambio de códigos. |

Esta distinción entre clientes confidenciales y públicos explica la evolución histórica de los flujos de OAuth 2.0 y por qué varios esquemas diseñados originalmente para el navegador han sido reemplazados.

---

## 2. Flujos Recomendados en la Actualidad

Los flujos vigentes cubren desde aplicaciones web tradicionales con servidor hasta integraciones automatizadas entre microservicios y dispositivos con entrada limitada.

### 2.1. Authorization Code

El flujo **Authorization Code** es el mecanismo más utilizado para aplicaciones web que cuentan con un servidor backend (clientes confidenciales). Su principal virtud arquitectónica es que utiliza al servidor de autorización como intermediario: el usuario nunca entrega su contraseña a la aplicación cliente y el `access_token` final viaja directamente de servidor a servidor, sin pasar jamás por el navegador del usuario.

De acuerdo con **RFC 6749** y la documentación de *OAuth 2.0 Flow Visualizer*, la secuencia de este flujo se desarrolla en seis pasos principales:

1. **Solicitud de autorización:** El cliente redirige el navegador del usuario hacia el endpoint `/authorize` del servidor de autorización, indicando su `client_id`, la `redirect_uri` registrada, los permisos solicitados (`scope`) y un parámetro `state` aleatorio para prevenir ataques de falsificación de petición en sitios cruzados (CSRF).
2. **Autenticación y consentimiento:** El servidor de autorización autentica al usuario directamente y le muestra los permisos que solicita la aplicación para que los apruebe.
3. **Retorno con código de autorización:** Si el usuario aprueba la solicitud, el servidor redirige el navegador de vuelta a la `redirect_uri` del cliente incluyendo un parámetro `code` temporal y el mismo valor `state` recibido inicialmente.
4. **Validación e intercambio en el backend:** El servidor backend del cliente verifica que el `state` coincida y realiza una petición HTTP `POST` directa al endpoint `/token` en formato `application/x-www-form-urlencoded` enviando `grant_type=authorization_code`, el `code` recibido, la `redirect_uri` exacta (si se incluyó en la solicitud inicial), el `client_id` y su autenticación de cliente confidencial.
5. **Emisión de tokens:** El servidor de autorización valida las credenciales del cliente, comprueba que el código sea válido, no haya expirado y no haya sido utilizado previamente, y responde con el `access_token` (y opcionalmente un `refresh_token`).
6. **Consumo de la API protegida:** El cliente utiliza el `access_token` obtenido para realizar peticiones al servidor de recursos.

Si durante la fase de autorización ocurre un error o el usuario deniega el permiso, la especificación **RFC 6749** establece que el servidor redirige al agente de usuario con el código de error correspondiente y el parámetro `state` original:

```http
HTTP/1.1 302 Found
Location: https://client.example.com/cb?error=access_denied&state=xyz
```

Aunque este diseño resuelve de forma robusta el escenario servidor a servidor, las aplicaciones públicas que carecen de un backend capaz de custodiar un `client_secret` requieren una capa adicional de verificación criptográfica para evitar que un atacante intercepte el código de autorización en tránsito.

### 2.2. Authorization Code + PKCE (RFC 7636)

**PKCE** (*Proof Key for Code Exchange*, definido en **RFC 7636**) es una extensión de seguridad del flujo Authorization Code diseñada originalmente para proteger a los **clientes públicos** (aplicaciones móviles nativas y SPAs). Su objetivo es impedir ataques de intercepción del código de autorización: incluso si un tercero logra capturar el `code` durante la redirección en el dispositivo o navegador, no podrá canjearlo por un token en el endpoint `/token` porque carece de la prueba criptográfica original. Hoy en día, PKCE se recomienda para **todo tipo de clientes** (incluidos los confidenciales) y constituye el flujo predeterminado en **OAuth 2.1**.

Como se documenta en la *Guía del Taller: OAuth 2.0 (Authorization Code + PKCE) y Bearer Tokens*, la protección criptográfica se apoya en dos parámetros generados localmente por el cliente antes de iniciar la redirección:

* **`code_verifier`:** Una cadena aleatoria segura para URLs (*URL-safe*) de entre 43 y 128 caracteres. Se conserva exclusivamente en la memoria local del cliente y nunca se envía en la URL del navegador.
* **`code_challenge`:** El hash SHA-256 del `code_verifier`, codificado en formato **Base64URL sin relleno (`=`)**, que se envía junto con el método `code_challenge_method=S256` en la petición inicial a `/authorize`.

Cuando el cliente acude posteriormente al endpoint `/token` para canjear el `code` recibido, debe enviar el `code_verifier` original. El servidor de autorización calcula entonces el hash SHA-256 en Base64URL de ese valor y confirma que sea idéntico al `code_challenge` recibido en el primer paso.

En la práctica del taller documentado en las fuentes, un cliente público identificado como `cli_1e8abd8695bcaafb` interactúa con un servidor de autorización (`http://172.29.81.80:8000`) y un servidor de recursos (`http://172.29.81.80:8001`) siguiendo esta URL de autorización:

```text
http://172.29.81.80:8000/authorize?response_type=code&client_id=cli_1e8abd8695bcaafb&redirect_uri=https://www.tryhackme.com&scope=profile:read%20products:read&code_challenge=cndFbZ_AYHplJNPB2wLN-fOxJZ4m6lZkXdNY8obtCCE&code_challenge_method=S256
```

La misma guía del taller proporciona un script de referencia en Python que automatiza la generación de `code_verifier`, `code_challenge` y `state`, el intercambio del código y la consulta a los endpoints protegidos `/api/profile` y `/api/products`:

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

Durante la implementación práctica de este flujo, la guía del taller destaca tres errores frecuentes que conviene vigilar: la exigencia de coincidencia exacta en `redirect_uri` (una mínima variación, como omitir `www.`, provoca `redirect_uri_mismatch`), el formato de los `scopes` separados por espacios sin espacios internos accidentales (por ejemplo, `products:read` y no `products: read`), y el vencimiento o reutilización del código de autorización, que es de un solo uso y devuelve `invalid_grant` si se intenta canjear dos veces.

### 2.3. Client Credentials

Cuando la comunicación ocurre estrictamente **entre servidores o máquina a máquina (M2M)** —sin la intervención de un usuario humano— no tiene sentido redirigir un navegador ni mostrar una pantalla de consentimiento. Para estos casos, **RFC 6749** (sección 4.4) define el flujo **Client Credentials**, en el cual el cliente actúa en su propio nombre o accede a recursos previamente acordados con el servidor de autorización.

Este flujo está restringido de forma obligatoria a **clientes confidenciales**, ya que la propia autenticación del cliente funciona como concesión de autorización. El cliente realiza una petición directa al endpoint `/token` enviando `grant_type=client_credentials`, un parámetro `scope` opcional y sus credenciales de autenticación en la cabecera HTTP, como ilustra el ejemplo normativo de **RFC 6749**:

```http
POST /token HTTP/1.1
Host: server.example.com
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials
```

Si la autenticación del cliente es válida, el servidor responde directamente con el `access_token`. La especificación establece que en este flujo **no se debe incluir un `refresh_token`**, puesto que el cliente posee sus propias credenciales para solicitar un nuevo token en cualquier momento cuando el anterior expire.

### 2.4. Device Code (RFC 8628)

El flujo **Device Code** (*Device Authorization Grant*), especificado en **RFC 8628**, resuelve el escenario de dispositivos que tienen capacidades de entrada limitadas o carecen de un navegador web completo y de teclado, tales como **televisores inteligentes (Smart TVs), dispositivos de sala sin navegador ni teclado o herramientas de línea de comandos (CLI)**.

En lugar de obligar al usuario a escribir credenciales complejas en un control remoto o una terminal restringida, este flujo permite que el dispositivo solicite la autorización para que el usuario la complete desde un dispositivo secundario que sí cuente con un navegador web completo. *(Nota sobre el alcance de las fuentes: la documentación disponible en el cuaderno —*OAuth 2.0 — OAuth* y *OAuth 2.0 Flow Visualizer*— identifica el propósito, el estándar RFC 8628 y los casos de uso de este flujo, pero no incluye el detalle paso a paso de sus parámetros HTTP ni ejemplos de peticiones específicas).*

---

## 3. Flujos Deprecados y su Eliminación en OAuth 2.1

La evolución de la seguridad web y la publicación de guías de mejores prácticas (como **RFC 9700**) llevaron a que dos de los flujos originales de **RFC 6749** quedaran marcados como **deprecados** y fueran eliminados por completo en **OAuth 2.1**.

### 3.1. Implicit Grant (Deprecado)

El flujo **Implicit** nació en 2012 como una alternativa simplificada y optimizada para aplicaciones ejecutadas en el navegador mediante JavaScript, con el fin de reducir los viajes de red al servidor. En lugar de emitir un código de autorización intermedio que luego se canjea en un backend, el servidor de autorización devolvía el **`access_token` directamente en el fragmento de la URL de redirección** tras el inicio de sesión del usuario.

En este flujo, el servidor de autorización no autentica al cliente y tampoco emite un `refresh_token`, por lo que al expirar el `access_token` el usuario debe repetir todo el proceso de autorización. Según documenta *OAuth 2.0 Flow Visualizer*, exponer el `access_token` directamente en el fragmento de la URL lo vuelve vulnerable a interceptaciones a través del historial del navegador, cabeceras `Referer` y redirecciones abiertas (*open redirectors*). Por este motivo, está deprecado y debe sustituirse por **Authorization Code + PKCE**.

### 3.2. Resource Owner Password Credentials (Deprecado)

El flujo **Resource Owner Password Credentials** (también llamado *Password Grant*) permitía que la aplicación cliente recolectara directamente el nombre de usuario y la contraseña del propietario del recurso y los enviara en una única petición `POST /token` para intercambiarlos por un `access_token` (y opcionalmente un `refresh_token`). **RFC 6749** advertía que solo debía utilizarse cuando existiera un grado de confianza extremo entre el usuario y la aplicación —por ejemplo, si el cliente formaba parte del propio sistema operativo del dispositivo— y no hubiera otro flujo disponible, obligando además al servidor a proteger el endpoint contra ataques de fuerza bruta mediante limitación de tasa (*rate-limitation*) o alertas.

Pese a esas cautelas, este flujo contradice el principio fundamental de OAuth 2.0: al exigir que el cliente manipule directamente la contraseña del usuario, anula los beneficios de la autorización delegada. En consecuencia, **OAuth 2.1** lo elimina por completo.

---

## 4. Comparativa Rápida para Elegir el Flujo Adecuado

La elección del flujo correcto depende del tipo de aplicación, de si interviene un usuario humano y de si el cliente puede custodiar un secreto de forma segura. La siguiente matriz consolida las recomendaciones vigentes según **RFC 6749**, *OAuth 2.0 Flow Visualizer* y **OAuth 2.1**.

| Flujo (*Grant Type*) | Tipo de Cliente | Intervención de Usuario | Estado Actual | Escenario de Uso Principal |
| :--- | :--- | :--- | :--- | :--- |
| **Authorization Code** | Confidencial | Sí | Vigente (se recomienda añadir PKCE) | Aplicaciones web con servidor backend seguro. |
| **Authorization Code + PKCE** | Público o Confidencial | Sí | **Estándar recomendado (OAuth 2.1)** | Aplicaciones móviles nativas, SPAs en navegador y clientes web modernos. |
| **Client Credentials** | Confidencial únicamente | No (M2M) | Vigente | Comunicación servidor a servidor, microservicios y tareas automatizadas. |
| **Device Code (RFC 8628)** | Público | Sí (en dispositivo secundario) | Vigente | Smart TVs, dispositivos sin navegador ni teclado y herramientas CLI. |
| **Implicit** | Público | Sí | **Deprecado (eliminado en OAuth 2.1)** | Reemplazado por Authorization Code + PKCE. |
| **Resource Owner Password** | Confidencial / Alta confianza | Sí (entrega contraseña al cliente) | **Deprecado (eliminado en OAuth 2.1)** | Obsoleto; reemplazado por Authorization Code + PKCE. |

---

## 5. Anatomía, Inspección y Ciclo de Vida de los Tokens

Comprender los flujos es solo la mitad del protocolo; la otra mitad consiste en saber interpretar la respuesta del servidor de autorización, presentar el token ante la API de recursos y gestionar su caducidad y renovación de manera segura.

### 5.1. Respuesta del Endpoint `/token` y Uso de Bearer Tokens (RFC 6750)

Cuando el intercambio en `/token` tiene éxito, el servidor de autorización responde con un objeto JSON y cabeceras HTTP estrictas (`Cache-Control: no-store` y `Pragma: no-cache`) para evitar que navegadores o proxies almacenen credenciales en caché. La especificación **RFC 6749** muestra esta estructura de respuesta exitosa:

```http
HTTP/1.1 200 OK
Content-Type: application/json;charset=UTF-8
Cache-Control: no-store
Pragma: no-cache

{
  "access_token":"2YotnFZFEjr1zCsicMWpAA",
  "token_type":"example",
  "expires_in":3600,
  "refresh_token":"tGzv3JOkF0XG5Qx2TlKWIA",
  "example_parameter":"example_value"
}
```

Si la petición al endpoint `/token` falla, el servidor responde habitualmente con un código HTTP `400 Bad Request` (o `401 Unauthorized` en ciertos fallos de autenticación de cliente) y un código de error ASCII estándar como `invalid_request`, `invalid_client`, `invalid_grant`, `unauthorized_client` o `unsupported_grant_type`. En caso de éxito, cada campo del objeto JSON cumple una función específica dentro del protocolo, tal como detallan **RFC 6749** y *OAuth 2.0 Flow Visualizer*:

| Campo | Función Principal | Notas de Implementación |
| :--- | :--- | :--- |
| **`access_token`** | Credencial utilizada para autenticar peticiones hacia el servidor de recursos. | Puede ser una cadena opaca o un JWT. |
| **`token_type`** | Indica cómo debe presentarse el token al servidor de recursos. | Habitualmente es `"Bearer"`. |
| **`expires_in`** | Tiempo de vida del `access_token` expresado en segundos. | Por ejemplo, `3600` equivale a 1 hora. |
| **`refresh_token`** | Credencial de mayor duración para solicitar nuevos `access_token`. | Opcional; no se emite en *Client Credentials* ni en *Implicit*. |
| **`scope`** | Permisos efectivamente concedidos al token. | Obligatorio si difiere del `scope` solicitado originalmente por el cliente. |
| **`id_token`** | JWT con atributos de identidad del usuario. | Presente únicamente cuando se utiliza **OpenID Connect**. |

En el estándar más extendido, los **Bearer Tokens (RFC 6750)** operan bajo el principio de *"quien lo porta, tiene acceso"*. Por ello, la *Guía del Taller* subraya que el `access_token` debe viajar siempre sobre **HTTPS** en producción, nunca enviarse como parámetro en la URL y presentarse únicamente en la cabecera HTTP `Authorization`:

```http
Authorization: Bearer <access_token>
```

Al validar esta cabecera, el servidor de recursos distingue dos errores estándar: **`401 Unauthorized`** cuando el token es inválido o ha caducado, y **`403 Forbidden`** cuando el token es válido pero carece de los *scopes* necesarios para el recurso solicitado.

### 5.2. Cómo Inspeccionar un Token: Opacos vs. JWT

La posibilidad de "descifrar" o leer el contenido de un `access_token` depende del formato elegido por el servidor de autorización, según explican **RFC 6749** (sección 1.4) y *OAuth 2.0 Flow Visualizer*:

1. **Tokens opacos:** Son cadenas aleatorias que no contienen datos legibles para el cliente; actúan únicamente como un identificador para que el servidor consulte internamente la autorización asociada (o mediante introspección de tokens, **RFC 7662**). El cliente no puede decodificarlos.
2. **JWT (*JSON Web Token*, RFC 7519 / RFC 9068):** Son tokens autocontenidos que agrupan los datos de autorización (estructurados en su *header* y *payload*) junto con una firma criptográfica verificable. Cuando un flujo emite un JWT, es posible inspeccionar su **header y payload** utilizando herramientas de decodificación como un **JWT Decoder**; dicha lectura revela la estructura de datos del token sin necesidad de conocer la clave de firma, aunque la validez criptográfica siempre corresponde verificarla al servidor.

### 5.3. Tiempos de Caducidad, Revocación y Renovación con `refresh_token`

OAuth 2.0 maneja distintos horizontes de caducidad para minimizar el impacto en caso de robo de credenciales, complementados por mecanismos de **revocación de tokens (RFC 7009)** para señalar cuando un token ya no es necesario:

* **Códigos de autorización (`code`):** Deben tener una vida muy corta (se recomienda un máximo de **10 minutos**) y ser estrictamente de **un solo uso**. Si el servidor detecta múltiples intentos de canjear el mismo código, **RFC 6749** recomienda revocar todos los tokens ya emitidos a partir de ese código comprometido.
* **Tokens de acceso (`access_token`):** Deben tener vida corta (minutos u horas), indicada en segundos por el campo `expires_in`.
* **Tokens de actualización (`refresh_token`):** Tienen una duración mayor y permiten obtener un nuevo `access_token` (con permisos iguales o más restrictivos) sin molestar al usuario para que vuelva a iniciar sesión.

Cuando el servidor de recursos responde `401 Unauthorized` por caducidad, el cliente envía una petición `POST /token` con `grant_type=refresh_token`, tal como muestra el comando de la *Guía del Taller*:

```bash
curl -X POST http://172.29.81.80:8000/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=refresh_token" \
  -d "client_id=cli_1e8abd8695bcaafb" \
  -d "refresh_token=TU_REFRESH_TOKEN"
```

En las implementaciones modernas alineadas con **OAuth 2.1**, se recomienda aplicar **Refresh Token Rotation**: cada vez que el cliente utiliza un `refresh_token`, el servidor lo invalida de inmediato y entrega uno nuevo en la respuesta. Como describen las consideraciones de seguridad de **RFC 6749**, si un atacante roba un `refresh_token` y tanto él como el cliente legítimo intentan usarlo, uno de los dos presentará un token ya invalidado, lo que alerta al servidor de autorización sobre la brecha de seguridad para que revoque el acceso de inmediato.
