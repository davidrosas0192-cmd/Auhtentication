# Guía de uso — Auth API

Guía práctica para consumir la API: conceptos, flujos paso a paso con `curl`, administración de usuarios, errores y solución de problemas.
Para levantar el entorno, arquitectura y decisiones de diseño ver el [README](README.md). Contrato funcional: [SDD](docs_auth-api.sdd.md) y [spec técnica](docs_auth-api-spec.md).

> Swagger (solo en `Development`): `https://localhost:7131/swagger`. Bandeja del SMTP fake (Mailpit): `http://localhost:8025`.

## Contenido

1. [Preparación](#1-preparación)
2. [Conceptos clave](#2-conceptos-clave)
3. [Primer acceso del Administrator inicial](#3-primer-acceso-del-administrator-inicial)
4. [Login](#4-login)
5. [Sesión: refresh y logout](#5-sesión-refresh-y-logout)
6. [Configurar MFA (enrollment)](#6-configurar-mfa-enrollment)
7. [Passkeys (FIDO2)](#7-passkeys-fido2)
8. [Recovery codes](#8-recovery-codes)
9. [Olvidé mi password](#9-olvidé-mi-password)
10. [Gestión de usuarios](#10-gestión-de-usuarios)
11. [Referencia de endpoints](#11-referencia-de-endpoints)
12. [Errores, bloqueos y límites](#12-errores-bloqueos-y-límites)
13. [Configuración relevante](#13-configuración-relevante)
14. [Solución de problemas](#14-solución-de-problemas)
15. [Limitaciones conocidas](#15-limitaciones-conocidas)

---

## 1. Preparación

```bash
cp .env.example .env && docker compose up -d      # SQL Server + SMTP fake
dotnet run --project src/AuthApi.Api --launch-profile https
```

(Antes de ejecutar, configure `ConnectionStrings:DefaultConnection` y `Jwt:SigningKey` con `dotnet user-secrets`; ver README.)

Variables usadas en los ejemplos (requieren `curl` y `jq`):

```bash
BASE=https://localhost:7131
alias api='curl -sk -H "Content-Type: application/json"'   # -k: certificado de desarrollo
```

> **Cookies:** el refresh token viaja en la cookie `rt` (`HttpOnly; Secure; SameSite=Strict; Path=/api/auth`). En `curl` use un cookie jar (`-c jar.txt -b jar.txt`) y HTTPS; en un navegador la gestiona el propio navegador (use `credentials: "include"` en `fetch`).

## 2. Conceptos clave

### Tipos de token

Todos son JWT firmados que se envían como `Authorization: Bearer <token>`, excepto el refresh token (cookie). Cada token lleva un `purpose` y **solo sirve en los endpoints de ese propósito**.

| Token | Cómo se obtiene | Para qué sirve | Vigencia | Un solo uso |
|---|---|---|---|---|
| `accessToken` | Login sin MFA, `mfa/verify`, `fido2/verify`, `enrollment/finish`, `refresh` | Todo lo demás (usuarios, passkeys, logout-all…) | 15 min | No |
| `refreshToken` | Cookie `rt` junto al access token | `POST /api/auth/refresh` y `logout` | 7 días, rota en cada uso | Sí (rotación) |
| `passwordChangeToken` | Login con password temporal | `password/change-temporary` | 10 min | Sí |
| `mfaLoginToken` | Login de usuario con MFA | `/api/auth/mfa/*` | 10 min | Sí |
| `enrollmentToken` | `setup/complete` de un canal | `enrollment/finish`, `passkeys/register/*`, `recovery-codes/generate` | 10 min | Sí |
| `mfaResetToken` | `recovery-codes/use` | Reconfigurar MFA (`setup/start` y `setup/complete`) | 10 min | Sí |
| token `password_reset` | Email de `password/forgot` | `password/reset` (va en el body) | 10 min | Sí |

Un token de un propósito usado en otro endpoint devuelve **403**; un token ya consumido, revocado o de un usuario desactivado devuelve **401**.

### Estados de la respuesta de login

El campo `status` indica qué debe hacer el cliente:

| `status` | Significado | Siguiente paso |
|---|---|---|
| `Authenticated` | Sesión creada | Usar `accessToken` |
| `MfaRequired` | Password correcto, falta segundo factor | Flujo de [§4.2](#42-login-con-mfa) con `mfaLoginToken` |
| `PasswordChangeRequired` | Password temporal | [§4.3](#43-password-temporal) con `passwordChangeToken` |

### Roles

| Rol | Puede |
|---|---|
| `Administrator` | CRUD de todos los usuarios, asignar/cambiar roles, revocar sesiones |
| `UserAdmin` | CRUD **solo de usuarios con rol `User`**; nunca asigna ni cambia roles |
| `User` | Login, gestionar su propio MFA/passkeys y su password |

## 3. Primer acceso del Administrator inicial

Al arrancar sin usuarios se siembra `InitialAdmin` (por defecto `admin` / `admin`) con **password temporal**, por lo que debe cambiarse antes de operar.

```bash
# 1) Login → passwordChangeToken
PCT=$(api -X POST $BASE/api/auth/login -d '{"username":"admin","password":"admin"}' | jq -r .passwordChangeToken)

# 2) Cambiar password (cumple la política: ≥10 caracteres, mayúscula, minúscula, dígito y especial)
api -c jar.txt -X POST $BASE/api/auth/password/change-temporary \
  -H "Authorization: Bearer $PCT" -d '{"newPassword":"Adm1n!Secure#2026"}'
```

Respuesta (y cookie `rt` en el jar):

```json
{ "status": "Authenticated", "accessToken": "eyJ...", "accessTokenExpiresAt": "2026-10-22T20:30:00Z" }
```

```bash
AT=$(api -c jar.txt -X POST $BASE/api/auth/login -d '{"username":"admin","password":"Adm1n!Secure#2026"}' | jq -r .accessToken)
```

## 4. Login

### 4.1 Login sin MFA

```bash
api -c jar.txt -X POST $BASE/api/auth/login -d '{"username":"jdoe","password":"S3cure!Passw0rd"}'
```

El `username` no distingue mayúsculas. Un usuario inexistente y un password incorrecto devuelven la **misma** respuesta `401` (no revela cuál falló).

### 4.2 Login con MFA

```bash
# 1) Password → mfaLoginToken
MFA=$(api -X POST $BASE/api/auth/login -d '{"username":"jdoe","password":"S3cure!Passw0rd"}' | jq -r .mfaLoginToken)

# 2) ¿Qué factores tiene?
api $BASE/api/auth/mfa/options -H "Authorization: Bearer $MFA"
# → { "availableChannels": ["Email","Sms"], "hasFido2": true, "defaultChannel": "Sms" }

# 3) Enviar OTP. Sin body usa el canal de uso más reciente (defaultChannel); o elija uno:
api -X POST $BASE/api/auth/mfa/send -H "Authorization: Bearer $MFA" -d '{"channel":"Email"}'
# → { "channel": "Email", "expiresAt": "..." }

# 4) Verificar el código recibido → sesión completa
api -c jar.txt -X POST $BASE/api/auth/mfa/verify -H "Authorization: Bearer $MFA" -d '{"code":"123456"}'
```

- El OTP tiene 6 dígitos, vence a los 5 min y hay 30 s mínimos entre reenvíos (`429` si se reenvía antes).
- En `Development` los SMS no se envían: el código aparece en el log de la API (`[DEV SMS]`); los emails se ven en Mailpit.
- 10 códigos erróneos bloquean ese canal 15 min (`423`).

**Con passkey (FIDO2) como segundo factor** — solo después del password (nunca como login único):

```bash
api -X POST $BASE/api/auth/mfa/fido2/options -H "Authorization: Bearer $MFA"   # → opciones WebAuthn (assertion)
# El navegador firma el challenge (ver §7.3) y se envía:
api -c jar.txt -X POST $BASE/api/auth/mfa/fido2/verify -H "Authorization: Bearer $MFA" \
  -d '{"assertionResponse": { ... }}'
```

### 4.3 Password temporal

Un usuario con password temporal (p. ej. recién creado por un administrador) recibe `PasswordChangeRequired` y **no** avanza a MFA hasta cambiarlo:

```bash
api -c jar.txt -X POST $BASE/api/auth/password/change-temporary \
  -H "Authorization: Bearer $PASSWORD_CHANGE_TOKEN" -d '{"newPassword":"N3w!Secure#Pass"}'
```

La respuesta continúa el flujo normal: `Authenticated` si no tiene MFA o `MfaRequired` si lo tiene. El cambio revoca las sesiones previas del usuario.

## 5. Sesión: refresh y logout

```bash
# Renovar: usa la cookie rt, devuelve nuevo access token y ROTA la cookie
api -b jar.txt -c jar.txt -X POST $BASE/api/auth/refresh

# Cerrar la sesión actual (revoca el refresh token de la cookie)
api -b jar.txt -c jar.txt -X POST $BASE/api/auth/logout            # 204

# Cerrar TODAS las sesiones del usuario
api -c jar.txt -X POST $BASE/api/auth/logout-all -H "Authorization: Bearer $AT"   # 204
```

**Reglas para el cliente**

- Renueve el access token cuando expire (o ante un `401`) llamando a `refresh`; reemplace siempre la cookie con la nueva.
- Un refresh token **solo se puede usar una vez**. Si se reutiliza uno ya rotado (señal de robo), se revoca toda la familia de sesiones, se registra `RefreshTokenReuseDetected` y todas esas sesiones deben volver a iniciar sesión. Evite reintentos concurrentes de `refresh` con la misma cookie.
- Cambiar el password, usar un recovery code, `logout-all` o que un administrador revoque sesiones invalida los refresh tokens **y** los access tokens vigentes (en este nodo de inmediato; en otros, hasta 60 s).

## 6. Configurar MFA (enrollment)

Requiere un `accessToken`. Canales: `email` y `sms`.

```bash
# 1) Iniciar: envía un OTP al canal. Email usa el email del perfil si no se indica destination;
#    SMS exige teléfono en formato E.164.
api -X POST $BASE/api/mfa/channels/sms/setup/start -H "Authorization: Bearer $AT" \
  -d '{"destination":"+15551234567"}'
# → { "pending": true, "channel": "Sms", "expiresAt": "..." }

# 2) Completar con el código → activa el canal y devuelve el enrollmentToken
ET=$(api -X POST $BASE/api/mfa/channels/sms/setup/complete -H "Authorization: Bearer $AT" \
  -d '{"code":"123456"}' | jq -r .enrollmentToken)

# 3) (Opcional) registrar una passkey con el mismo enrollmentToken: ver §7

# 4) Cerrar el enrollment
api -c jar.txt -X POST $BASE/api/mfa/enrollment/finish -H "Authorization: Bearer $ET"
```

Respuesta del paso 4 (la **primera vez**):

```json
{
  "status": "Authenticated",
  "accessToken": "eyJ...",
  "accessTokenExpiresAt": "...",
  "recoveryCodes": ["12345678", "23456789", "... 8 códigos en total"]
}
```

> **Guarde los recovery codes en este momento.** Se devuelven en texto plano una sola vez y no pueden regenerarse por API.

Desde este momento el login del usuario exige segundo factor. Un usuario con SSO habilitado no puede configurar MFA (`409`).

## 7. Passkeys (FIDO2)

Las passkeys son un **segundo factor** (no reemplazan al password). El registro exige un `enrollmentToken` (ver §6).

### 7.1 Registrar

```bash
# 1) Opciones WebAuthn de creación
api -X POST $BASE/api/passkeys/register/options -H "Authorization: Bearer $ET"

# 2) Tras la ceremonia en el navegador (§7.3), enviar la atestación
api -X POST $BASE/api/passkeys/register/verify -H "Authorization: Bearer $ET" \
  -d '{"deviceName":"MacBook Touch ID","attestationResponse":{ ... }}'
```

### 7.2 Listar y eliminar (con `accessToken`)

```bash
api $BASE/api/passkeys -H "Authorization: Bearer $AT"
api -X DELETE $BASE/api/passkeys/<id> -H "Authorization: Bearer $AT"     # 204
```

No se puede eliminar el último factor verificado de un usuario con MFA habilitado (`409`).

### 7.3 Ejemplo de cliente (navegador)

El servidor devuelve y recibe binarios en **base64url**; hay que convertirlos hacia/desde `ArrayBuffer`.

```js
const b64uToBuf = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0)).buffer;
const bufToB64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

// Registro
async function registerPasskey(enrollmentToken, deviceName) {
  const headers = { "Authorization": `Bearer ${enrollmentToken}`, "Content-Type": "application/json" };
  const opts = await (await fetch("/api/passkeys/register/options", { method: "POST", headers, body: "{}" })).json();

  opts.challenge = b64uToBuf(opts.challenge);
  opts.user.id = b64uToBuf(opts.user.id);
  (opts.excludeCredentials ?? []).forEach(c => c.id = b64uToBuf(c.id));

  const cred = await navigator.credentials.create({ publicKey: opts });
  const attestationResponse = {
    id: cred.id,
    rawId: bufToB64u(cred.rawId),
    type: cred.type,
    response: {
      attestationObject: bufToB64u(cred.response.attestationObject),
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
    },
  };
  return fetch("/api/passkeys/register/verify", { method: "POST", headers, body: JSON.stringify({ deviceName, attestationResponse }) });
}

// Login (segundo factor) con el mfaLoginToken
async function loginWithPasskey(mfaLoginToken) {
  const headers = { "Authorization": `Bearer ${mfaLoginToken}`, "Content-Type": "application/json" };
  const opts = await (await fetch("/api/auth/mfa/fido2/options", { method: "POST", headers, body: "{}" })).json();

  opts.challenge = b64uToBuf(opts.challenge);
  opts.allowCredentials.forEach(c => c.id = b64uToBuf(c.id));

  const cred = await navigator.credentials.get({ publicKey: opts });
  const assertionResponse = {
    id: cred.id,
    rawId: bufToB64u(cred.rawId),
    type: cred.type,
    response: {
      authenticatorData: bufToB64u(cred.response.authenticatorData),
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      signature: bufToB64u(cred.response.signature),
      userHandle: cred.response.userHandle ? bufToB64u(cred.response.userHandle) : null,
    },
  };
  return fetch("/api/auth/mfa/fido2/verify", { method: "POST", headers, credentials: "include", body: JSON.stringify({ assertionResponse }) });
}
```

Requisitos: `Passkeys:RelyingPartyId` debe coincidir con el dominio del front y su origen estar en `Passkeys:Origins` (por defecto `localhost` y `https://localhost:3000`). Las ceremonias expiran a los 5 min y el challenge es de un solo uso.

> Este ejemplo sigue el formato esperado por la API, pero no se probó con un autenticador real (ver [limitaciones](#15-limitaciones-conocidas)).

## 8. Recovery codes

Son 8 códigos de 8 dígitos, de **un solo uso**, generados **una única vez** por usuario.

```bash
# Cuántos quedan
api $BASE/api/mfa/recovery-codes/remaining-count -H "Authorization: Bearer $AT"   # → { "remaining": 5 }

# Generarlos (normalmente ya vienen en enrollment/finish). 409 si ya existen (usados o no).
api -X POST $BASE/api/mfa/recovery-codes/generate -H "Authorization: Bearer $AT"
```

### Perdí mi segundo factor

El endpoint es anónimo (no hay sesión posible) y se autentica con usuario + código:

```bash
RESET=$(api -X POST $BASE/api/mfa/recovery-codes/use -d '{"username":"jdoe","code":"12345678"}' | jq -r .mfaResetToken)
```

Efectos inmediatos: el código queda usado; **todos** los canales y passkeys se desactivan; MFA queda deshabilitado; se revocan todas las sesiones. Luego se reconfigura MFA desde cero con el `mfaResetToken` en lugar del access token:

```bash
api -X POST $BASE/api/mfa/channels/email/setup/start    -H "Authorization: Bearer $RESET" -d '{}'
ET=$(api -X POST $BASE/api/mfa/channels/email/setup/complete -H "Authorization: Bearer $RESET" -d '{"code":"123456"}' | jq -r .enrollmentToken)
api -c jar.txt -X POST $BASE/api/mfa/enrollment/finish -H "Authorization: Bearer $ET"
```

En este re-enrollment **no se entregan nuevos recovery codes** (los restantes siguen vigentes). Los intentos fallidos con códigos incorrectos cuentan para el bloqueo de la cuenta.

## 9. Olvidé mi password

```bash
# 1) Solicitar. SIEMPRE responde 200, exista o no el usuario; el email solo se envía si existe.
api -X POST $BASE/api/auth/password/forgot -d '{"username":"jdoe"}'

# 2) El email contiene un enlace con ?token=... (plantilla PasswordReset:ResetUrlTemplate).
#    El front toma el token y lo envía:
api -X POST $BASE/api/auth/password/reset -d '{"token":"eyJ...","newPassword":"Reset!Passw0rd#9"}'     # 204
```

El token es de un solo uso y vence a los 10 min. El reset cambia el password, desbloquea la cuenta y revoca todas las sesiones. En desarrollo, el email se ve en Mailpit (`http://localhost:8025`).

## 10. Gestión de usuarios

Requiere `accessToken` de `Administrator` o `UserAdmin`. Un `UserAdmin` solo ve y modifica usuarios con rol `User`; intentar tocar a otros devuelve `403`.

```bash
# Crear. Sin "password" el servidor genera uno temporal y lo devuelve UNA vez.
api -X POST $BASE/api/users -H "Authorization: Bearer $AT" -d '{
  "username":"jdoe","email":"jdoe@example.com","firstName":"John","lastName":"Doe",
  "role":"User","city":"Lima","country":"PE"
}'
# → 201 { "user": { "id": "...", "role": "User", "temporaryPassword": true, ... }, "generatedPassword": "..." }
```

- **Rol al crear:** solo un `Administrator` puede indicar `role` (`Administrator`, `UserAdmin` o `User`). Si un `UserAdmin` envía `role`, se ignora y el usuario se crea como `User`.
- El usuario deberá cambiar el password temporal en su primer login (§4.3). El email de perfil no se verifica.

```bash
# Listar (paginado; por defecto solo activos)
api "$BASE/api/users?page=1&pageSize=20&search=doe&includeInactive=false" -H "Authorization: Bearer $AT"
# → { "items": [...], "page": 1, "pageSize": 20, "totalCount": 1 }

# Detalle
api $BASE/api/users/<id> -H "Authorization: Bearer $AT"

# Actualizar (perfil completo; role e isSsoEnabled son opcionales)
api -X PUT $BASE/api/users/<id> -H "Authorization: Bearer $AT" -d '{
  "email":"jdoe@example.com","firstName":"John","lastName":"Doe","role":"UserAdmin"
}'

# Baja lógica (reversible) y reactivación
api -X DELETE $BASE/api/users/<id>          -H "Authorization: Bearer $AT"   # 204; revoca sus sesiones
api -X PUT    $BASE/api/users/<id>/activate -H "Authorization: Bearer $AT" -d '{}'

# Revocar sesiones de otro usuario (refresh + access tokens)
api -X POST $BASE/api/users/<id>/revoke-sessions -H "Authorization: Bearer $AT"   # 204
```

Reglas a tener en cuenta:

- Solo un `Administrator` puede cambiar `role`; un `UserAdmin` que lo intente recibe `403`.
- Nadie puede cambiar su propio rol ni desactivarse a sí mismo (`409`).
- `isSsoEnabled: true` falla con `409` si el usuario tiene MFA habilitado (y viceversa): son mutuamente excluyentes.
- `username` y `email` son únicos y no distinguen mayúsculas (`409` si ya existen).
- No existe borrado físico.

## 11. Referencia de endpoints

| Método | Ruta | Token requerido | Notas |
|---|---|---|---|
| POST | `/api/auth/login` | — | Rate limit: login |
| POST | `/api/auth/password/change-temporary` | `passwordChangeToken` | |
| POST | `/api/auth/password/forgot` | — | Siempre 200. Rate limit: forgot |
| POST | `/api/auth/password/reset` | — (token en body) | 204. Rate limit: forgot |
| GET | `/api/auth/mfa/options` | `mfaLoginToken` | |
| POST | `/api/auth/mfa/send` | `mfaLoginToken` | Body `{ "channel"?: "Email"\|"Sms" }`. Rate limit: mfa-send |
| POST | `/api/auth/mfa/verify` | `mfaLoginToken` | Body `{ "code" }` |
| POST | `/api/auth/mfa/fido2/options` | `mfaLoginToken` | Rate limit: mfa-send |
| POST | `/api/auth/mfa/fido2/verify` | `mfaLoginToken` | Body `{ "assertionResponse" }` |
| POST | `/api/auth/refresh` | Cookie `rt` | Rota la cookie |
| POST | `/api/auth/logout` | Cookie `rt` | 204 |
| POST | `/api/auth/logout-all` | `accessToken` | 204 |
| POST | `/api/mfa/channels/{email\|sms}/setup/start` | `accessToken` o `mfaResetToken` | Rate limit: mfa-send |
| POST | `/api/mfa/channels/{email\|sms}/setup/complete` | `accessToken` o `mfaResetToken` | Devuelve `enrollmentToken` |
| POST | `/api/mfa/enrollment/finish` | `enrollmentToken` | Habilita MFA; devuelve sesión |
| POST | `/api/mfa/recovery-codes/generate` | `accessToken` o `enrollmentToken` | 409 si ya existen |
| GET | `/api/mfa/recovery-codes/remaining-count` | `accessToken` | |
| POST | `/api/mfa/recovery-codes/use` | — (username + code) | Rate limit: login |
| POST | `/api/passkeys/register/options` | `enrollmentToken` | |
| POST | `/api/passkeys/register/verify` | `enrollmentToken` | Body `{ "deviceName", "attestationResponse" }` |
| GET | `/api/passkeys` | `accessToken` | |
| DELETE | `/api/passkeys/{id}` | `accessToken` | 204 / 404 / 409 |
| POST | `/api/users` | `accessToken` (Admin, UserAdmin) | 201 |
| GET | `/api/users`, `/api/users/{id}` | `accessToken` (Admin, UserAdmin) | |
| PUT | `/api/users/{id}` | `accessToken` (Admin, UserAdmin) | |
| DELETE | `/api/users/{id}` | `accessToken` (Admin, UserAdmin) | Baja lógica, 204 |
| PUT | `/api/users/{id}/activate` | `accessToken` (Admin, UserAdmin) | |
| POST | `/api/users/{id}/revoke-sessions` | `accessToken` (Admin, UserAdmin) | 204 |
| GET | `/api/test/admin-only` · `user-admin-only` · `user-only` | `accessToken` con ese rol | Para probar JWT/roles |
| GET/POST | `/api/saml2/metadata` · `login` · `acs` · `logout` | — | 503 mientras `Sso:Enabled=false` |

## 12. Errores, bloqueos y límites

Todos los errores usan `application/problem+json` (sin stack traces):

```json
{
  "status": 400,
  "title": "Solicitud inválida.",
  "detail": "Uno o más campos no son válidos.",
  "errors": { "newPassword": ["Debe tener al menos 10 caracteres.", "Debe contener un dígito."] },
  "traceId": "0HN...",
  "instance": "/api/auth/password/change-temporary"
}
```

| HTTP | Cuándo |
|---|---|
| 400 | Validación (campos, política de password, rol desconocido, atestación FIDO2 inválida) |
| 401 | Credenciales/OTP/recovery code incorrectos; token ausente, expirado, ya consumido o revocado; refresh inválido |
| 403 | Token de otro propósito, rol insuficiente o usuario fuera del alcance del `UserAdmin` |
| 404 | Recurso inexistente |
| 409 | Regla de negocio: MFA ⊕ SSO, recovery codes ya generados, username/email duplicado, canal ya configurado, último factor MFA, autodesactivación |
| 423 | Cuenta o canal bloqueado temporalmente |
| 429 | Rate limit excedido (cabecera `Retry-After`) o reenvío de OTP antes de 30 s |
| 501 / 503 | SSO habilitado sin implementación / SSO deshabilitado; fallo al enviar OTP |

**Bloqueos (por defecto, configurables)**

| Qué | Umbral | Duración |
|---|---|---|
| Password (y recovery codes) | 5 intentos fallidos | 15 min (se desbloquea solo o con un reset de password) |
| Canal OTP | 10 códigos erróneos | 15 min |
| FIDO2 | 10 intentos fallidos por ceremonia | La ceremonia se descarta; solicite nuevas opciones |

**Rate limiting por IP** (ventana de 60 s): login y recovery-codes/use 10, mfa-send (incluye `setup/start` y `fido2/options`) 5, forgot/reset 5.

## 13. Configuración relevante

Todo en `appsettings.json` / variables de entorno (`Seccion__Clave`). Las más útiles:

| Clave | Por defecto | Efecto |
|---|---|---|
| `Jwt:SigningKey` | *(vacía, obligatoria, ≥32 caracteres)* | Firma de JWT; no la versione |
| `Jwt:AccessTokenExpirationMinutes` / `PurposeTokenExpirationMinutes` / `RefreshTokenExpirationDays` | 15 / 10 / 7 | Vigencias |
| `Jwt:RefreshTokenCookieSecure` | `true` | Con `false` la cookie viaja por HTTP (solo pruebas) |
| `PasswordPolicy:*` | 10 caracteres, mayús/minús/dígito/especial | Política de passwords |
| `Mfa:OtpLength`, `OtpExpirationMinutes`, `ResendCooldownSeconds` | 6 / 5 / 30 | OTP |
| `Lockout:*` | 5 / 10 / 10 / 15 min | Bloqueos |
| `RateLimiting:*` | ver §12 | Límites por endpoint |
| `Notifications:Email` | SMTP fake en `localhost:1025` | Proveedor `Smtp` en producción; `Log` solo en Development |
| `Notifications:Sms` | `Twilio` (`Log` en Development) | Credenciales en secretos |
| `PasswordReset:ResetUrlTemplate` | `https://localhost:3000/reset-password?token={token}` | Enlace del email; `{token}` se sustituye |
| `Passkeys:RelyingPartyId` / `Origins` | `localhost` / `https://localhost:3000` | Deben coincidir con su front |
| `Cors:AllowedOrigins` | `[]` (CORS cerrado) | Orígenes del front, con credenciales |
| `Sso:Enabled` | `false` | Activa las rutas `/api/saml2/*` |
| `InitialAdmin:*` | `admin` / `admin@localhost` / `admin` | Fuera de Development debe cambiarse el password o la API no siembra el admin |

## 14. Solución de problemas

| Síntoma | Causa probable |
|---|---|
| La API no arranca: `SigningKey field is required` | Falta `Jwt:SigningKey` (user-secrets o `Jwt__SigningKey`) |
| La API no arranca: error de conexión a SQL Server | Contenedor no sano, puerto distinto (`SQLSERVER_PORT`) o cadena de conexión errónea |
| `curl` no envía/guarda la cookie `rt` | Use HTTPS (la cookie es `Secure`), un cookie jar, y llame a rutas bajo `/api/auth` (su `Path`) |
| `403` en un endpoint con token válido | Es un token de otro propósito (p. ej. `mfaLoginToken` en un endpoint de `accessToken`) |
| `401` repentino tras usar un token una segunda vez | Los tokens de propósito y los refresh son de un solo uso; repita el paso anterior del flujo |
| `401` en todas las sesiones de un usuario | Reuse de refresh detectado, cambio de password, recovery code, logout-all o revocación por un admin |
| No llega el OTP por SMS en desarrollo | El proveedor es `Log`: el código está en el log de la API |
| No llega el email | Revise Mailpit (`:8025`) y que `docker compose` esté sano |
| `409` al pedir `setup/start` de un canal | Ese canal ya está verificado y activo |
| `423 Locked` | Espere la duración del bloqueo o, para la cuenta, haga un reset de password |
| Passkey: `attestationResponse` inválida | `RelyingPartyId`/`Origins` no coinciden con el origen real del front, o falta la conversión base64url |

## 15. Limitaciones conocidas

- **FIDO2:** el formato de los ejemplos sigue lo que espera la API, pero la ceremonia completa no se probó con un autenticador real; valídela en su entorno.
- **Passkey sobre MFA ya activo:** el registro de passkeys exige un `enrollmentToken`, que solo se emite al completar la configuración de un canal. Un usuario cuyos canales ya están verificados no puede obtenerlo sin configurar un canal nuevo (p. ej. SMS).
- **SAML2:** contrato preparado, sin implementación de ComponentSpace (503 inactivo / 501 si se activa sin implementación).
- **Recovery codes:** no hay regeneración por API; la única vía es el borrado manual en base de datos.
- **Auditoría:** solo escritura; se consulta directamente en la tabla `AuditLogs`.
