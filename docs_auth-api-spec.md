# Especificación Técnica — Auth API

## 1. Propósito y alcance

API dedicada exclusivamente a autenticación: login con password, MFA (OTP por Email/SMS), Passkeys (FIDO2) como factor MFA, SAML2 (SSO) preparado pero inactivo, gestión de usuarios (alta/baja/edición), y emisión/rotación segura de JWT (access + refresh token).

No incluye: lógica de negocio de otros dominios, autorización granular por recurso (solo por rol), ni UI.

---

## 2. Arquitectura

```
AuthApi/
 ├── AuthApi.Api/                 → Controllers, Middlewares, Program.cs, Swagger
 ├── AuthApi.Application/         → Services, DTOs, Interfaces, Validators, Policies
 ├── AuthApi.Domain/               → Entidades, Enums, invariantes de negocio
 ├── AuthApi.Infrastructure/       → EF Core, Repos, Providers (JWT, Notificaciones, Fido2, SAML)
 └── AuthApi.Infrastructure.Migrations/
```

Separación por módulos funcionales: `Auth`, `Mfa`, `Passkeys`, `Saml2`, `Users`, `Testing`.

Principios: Clean Architecture, Dependency Inversion (interfaces en `Application`, implementaciones en `Infrastructure`), CQRS ligero (no obligatorio MediatR, pero servicios con métodos de intención clara).

---

## 3. Modelo de datos (EF Core / SQL Server)

### 3.1 `User`
| Campo | Tipo | Notas |
|---|---|---|
| Id | Guid | PK |
| Username | nvarchar(100) | único, **case-insensitive** (collation `Latin1_General_CI_AS` o default CI de SQL Server), usado para auth |
| Email | nvarchar(256) | único, case-insensitive, independiente de Username |
| PasswordHash | nvarchar(max) | Argon2id, siempre requerido |
| TemporaryPassword | bit | default `false`; fuerza cambio de password en próximo login |
| FirstName / LastName | nvarchar(100) | |
| AddressLine1/2, City, State, ZipCode, Country | nvarchar | |
| Role | nvarchar(50) | Administrator, UserAdmin, User (extensible) |
| IsMfaEnabled | bit | true solo cuando hay ≥1 factor realmente verificado |
| IsSsoEnabled | bit | mutuamente excluyente con IsMfaEnabled |
| IsActive | bit | baja lógica, **reversible** |
| SecurityStamp | uniqueidentifier | cambia en eventos críticos, invalida access tokens vigentes |
| FailedPasswordAttempts | int | |
| PasswordLockedUntil | datetime2? | |
| CreatedAt / UpdatedAt | datetime2 | UTC |

Regla de dominio (invariante en `Domain`, no solo en controller):
```csharp
if (user.IsMfaEnabled && user.IsSsoEnabled)
    throw new BusinessRuleException("Un usuario no puede tener MFA y SSO habilitados simultáneamente.");
```

### 3.2 `UserMfaChannel`
| Campo | Tipo |
|---|---|
| Id | Guid |
| UserId | FK |
| ChannelType | enum (Email, Sms) |
| Destination | nvarchar(256) — puede diferir del `User.Email` |
| IsActive | bit |
| VerifiedAt | datetime2? |
| LastUsedAt | datetime2? — determina el `defaultChannel` |
| FailedAttempts | int |
| LockedUntil | datetime2? |
| CreatedAt | datetime2 |

### 3.3 `MfaChallenge`
| Campo | Tipo |
|---|---|
| Id | Guid |
| UserId | FK |
| ChannelType | enum (Email, Sms) |
| Purpose | enum (Enrollment, Login) |
| CodeHash | nvarchar(max) (SHA256) |
| ExpiresAt | datetime2 |
| ConsumedAt | datetime2? |
| Attempts | int |
| CreatedAt | datetime2 |

### 3.4 `UserPasskey`
| Campo | Tipo |
|---|---|
| Id | Guid |
| UserId | FK |
| DeviceName | nvarchar(100) — asignado por el usuario |
| CredentialId | nvarchar(max) |
| PublicKey | nvarchar(max) |
| SignCount | int |
| IsActive | bit |
| CreatedAt | datetime2 |

### 3.5 `Fido2Transaction`
| Campo | Tipo |
|---|---|
| Id | Guid |
| UserId | FK |
| Challenge | nvarchar(max) (base64) |
| Type | enum (Registration, Assertion) |
| ExpiresAt | datetime2 |
| CreatedAt | datetime2 |

### 3.6 `RecoveryCode`
| Campo | Tipo |
|---|---|
| Id | Guid |
| UserId | FK |
| CodeHash | nvarchar(max) — 8 dígitos, hasheado |
| UsedAt | datetime2? |
| CreatedAt | datetime2 |

Regla: 8 códigos generados **una sola vez**. Endpoint de generación valida `WHERE NOT EXISTS` — si ya existen códigos (usados o no), rechaza con 409. Única forma de regenerar: borrado manual en BD.

Uso de un recovery code:
- Marca `UsedAt`.
- Desactiva (no borra) todos los `UserMfaChannel.IsActive=false` y `UserPasskey.IsActive=false` del usuario.
- Revoca todos los refresh tokens activos (logout-all implícito).
- Usuario debe reconfigurar MFA desde cero.

### 3.7 `RefreshToken`
| Campo | Tipo |
|---|---|
| Id | Guid |
| UserId | FK |
| TokenHash | nvarchar(max) (SHA256) |
| FamilyId | Guid — agrupa la cadena de rotación |
| CreatedAt | datetime2 |
| ExpiresAt | datetime2 |
| CreatedByIp | nvarchar(45) |
| RevokedAt | datetime2? |
| RevokedByIp | nvarchar(45)? |
| ReplacedByTokenHash | nvarchar(max)? |
| RevokedReason | enum? (Rotated, Logout, LogoutAll, ReuseDetected, AdminRevoked, PasswordChanged, RecoveryCodeUsed) |

### 3.8 `AuditLog`
| Campo | Tipo |
|---|---|
| Id | Guid |
| ActorUserId | Guid? (null = sistema) |
| Action | nvarchar(100) (enum: LoginSuccess, LoginFailed, AccountLocked, MfaEnrolled, MfaChannelDisabled, RecoveryCodeUsed, RecoveryCodesGenerated, UserCreated, UserUpdated, UserDeactivated, UserActivated, RoleChanged, RefreshTokenRotated, RefreshTokenRevoked, RefreshTokenReuseDetected, PasswordChanged, PasswordResetRequested, PasswordResetCompleted) |
| Entity / EntityId | nvarchar(100) / nvarchar(100) |
| Metadata | nvarchar(max) (JSON) |
| IpAddress | nvarchar(45) |
| UserAgent | nvarchar(512) |
| CreatedAt | datetime2 |

Sin endpoints de lectura expuestos en esta fase (acceso directo a BD).

---

## 4. Flujos de autenticación

### 4.1 Login — password

```
POST /api/auth/login  { username, password }
```
1. Busca usuario (case-insensitive). Si no existe o password inválido → 401 genérico (no revela cuál falló), incrementa `FailedPasswordAttempts`.
2. Si `FailedPasswordAttempts >= PasswordMaxAttempts` → `PasswordLockedUntil = now + LockoutDurationMinutes`, audita `AccountLocked`, 423 Locked.
3. Si `PasswordLockedUntil > now` → 423 Locked.
4. Password correcto → resetea contador.
5. Si `TemporaryPassword == true` → emite `passwordChangeToken` (purpose=password_change, corto, one-time). **No continúa** a MFA todavía.
6. Si `IsMfaEnabled == false` → emite `accessToken` + `refreshToken` (cookie) directamente.
7. Si `IsMfaEnabled == true` → emite `mfaLoginToken` (purpose=mfa_login, corto).

### 4.2 Cambio de password temporal
```
POST /api/auth/password/change-temporary
  Authorization: Bearer <passwordChangeToken>
  { newPassword }
```
Valida política de password → actualiza hash, `TemporaryPassword=false`, rota `SecurityStamp`. Continúa el flujo normal (evalúa MFA como en paso 6/7 de 4.1).

### 4.3 MFA — login (con canal ya configurado)
```
GET  /api/auth/mfa/options     Authorization: Bearer <mfaLoginToken>
  → { availableChannels: ["Email","Sms"], hasFido2: true, defaultChannel: "Email" }

POST /api/auth/mfa/send        Authorization: Bearer <mfaLoginToken>
  { channel?: "Sms" }          // opcional, default = defaultChannel
  → genera MfaChallenge (Purpose=Login), envía OTP

POST /api/auth/mfa/verify      Authorization: Bearer <mfaLoginToken>
  { code }
  → valida OTP, consume challenge, LastUsedAt del canal, emite accessToken + refreshToken
```
Fido2 como alternativa de verificación en este mismo paso:
```
POST /api/auth/mfa/fido2/options   Authorization: Bearer <mfaLoginToken>
POST /api/auth/mfa/fido2/verify    Authorization: Bearer <mfaLoginToken>
  → mismo resultado: accessToken + refreshToken
```
`defaultChannel` = canal con `LastUsedAt` más reciente, o el primero verificado si ninguno se ha usado aún.

### 4.4 Enrollment MFA (usuario ya autenticado)
```
POST /api/mfa/channels/{email|sms}/setup/start
  Authorization: Bearer <accessToken>
  → genera MfaChallenge (Purpose=Enrollment), envía OTP, { pending: true }

POST /api/mfa/channels/{email|sms}/setup/complete
  { code }
  → valida OTP, activa UserMfaChannel
  → emite enrollmentToken (purpose=mfa_enrollment, corto, one-time, scope limitado a /api/mfa/* y /api/passkeys/register/*)
```
Registro adicional de Fido2 (opcional, usando el mismo `enrollmentToken`):
```
POST /api/passkeys/register/options   Authorization: Bearer <enrollmentToken>
POST /api/passkeys/register/verify    Authorization: Bearer <enrollmentToken>
  { deviceName, attestationResponse }
```
Cierre del enrollment:
```
POST /api/mfa/enrollment/finish       Authorization: Bearer <enrollmentToken>
  → valida que exista ≥1 factor real activo
  → User.IsMfaEnabled = true
  → genera y devuelve los 8 recovery codes (una única vez, texto plano solo en esta respuesta)
  → emite accessToken + refreshToken normales (reemplaza enrollmentToken)
```

### 4.5 Passkeys — login directo (como alternativa a OTP, no como reemplazo de password)
Importante: **Fido2 es un factor MFA**, no un método de login primario independiente. Solo se invoca dentro del paso 4.3 (`mfa/fido2/*`), nunca sin haber validado password antes. No existe "login solo con passkey".

### 4.6 Forgot / Reset Password
```
POST /api/auth/password/forgot   { username }
  → Si existe: genera token purpose=password_reset (JWT corto, one-time), envía link/código por EMAIL (no SMS)
  → Respuesta 200 siempre (no revela existencia de usuario)

POST /api/auth/password/reset   { token, newPassword }
  → Valida token y política de password
  → Actualiza hash, rota SecurityStamp
  → Revoca TODOS los refresh tokens activos del usuario (RevokedReason=PasswordChanged)
```

### 4.7 Recovery codes
```
POST /api/mfa/recovery-codes/generate     Authorization: Bearer <accessToken o enrollmentToken>
  → Solo si no existen códigos previos (WHERE NOT EXISTS); si ya existen → 409
  → Genera 8 códigos de 8 dígitos, devuelve en texto plano UNA sola vez

GET  /api/mfa/recovery-codes/remaining-count   Authorization: Bearer <accessToken>
  → { remaining: 5 }

POST /api/mfa/recovery-codes/use
  { username, code }
  → Valida, marca UsedAt, desactiva factores MFA, revoca refresh tokens, audita
  → Emite un token limitado para iniciar reconfiguración de MFA (purpose=mfa_reset)
```

### 4.8 Logout y revocación
```
POST /api/auth/logout                          → revoca refresh token actual (cookie), RevokedReason=Logout
POST /api/auth/logout-all   Bearer <accessToken> → revoca todas las familias activas del usuario
POST /api/users/{id}/revoke-sessions           → Administrator/UserAdmin, revoca sesiones de otro usuario
```

---

## 5. SSO / SAML2 (ComponentSpace) — preparado, inactivo

```
GET  /api/saml2/metadata
GET  /api/saml2/login
POST /api/saml2/acs
POST /api/saml2/logout
```
Si `Sso:Enabled = false` → 503. Habilitar SSO en un usuario (`IsSsoEnabled=true`) solo permitido si `IsMfaEnabled=false` (regla de dominio simétrica).

---

## 6. Passkeys (FIDO2NetLib)

```
POST /api/passkeys/register/options   (dentro de enrollmentToken, ver 4.4)
POST /api/passkeys/register/verify
POST /api/passkeys/{id}   GET (listar, con DeviceName)
DELETE /api/passkeys/{id}
```
Ceremonias respaldadas por `Fido2Transaction` (challenge guardado server-side, expira).

---

## 7. Gestión de usuarios

```
POST   /api/users          Administrator, UserAdmin
GET    /api/users
GET    /api/users/{id}
PUT    /api/users/{id}
DELETE /api/users/{id}     → IsActive = false (lógica, reversible)
PUT    /api/users/{id}/activate   → IsActive = true
```
Jerarquía de asignación de roles: **solo `Administrator`** puede asignar/cambiar roles (incluido crear otro Administrator o UserAdmin). `UserAdmin` puede crear/editar usuarios pero **no puede asignar ni modificar el campo `Role`** (queda fijo en `User` al crear, o rechazado si intenta cambiarlo).

Email del perfil: no se verifica en el alta — se confía en el dato ingresado por el admin que registra al usuario.

---

## 8. Endpoints de prueba de roles (dummy data)

```
GET /api/test/admin-only        [Authorize(Roles="Administrator")]
GET /api/test/user-admin-only   [Authorize(Roles="UserAdmin")]
GET /api/test/user-only         [Authorize(Roles="User")]
```

---

## 9. JWT — Access Token, Refresh Token, tokens de propósito

### 9.1 Access Token
- Claims: `sub`, `role`, `jti`, `sst` (security stamp), `purpose=access`, `iat`, `exp`.
- Vida corta (default 15 min, configurable).
- `sst` se valida contra `User.SecurityStamp` en un filtro de autorización (con cache corto en memoria ~60s) — permite invalidar tokens vigentes en eventos críticos sin blacklist completa.

### 9.2 Refresh Token — rotación con detección de reuse
1. Cookie `HttpOnly, Secure, SameSite=Strict, Path=/api/auth/refresh`.
2. Al usar `/api/auth/refresh`: busca por hash.
   - No existe → 401.
   - Existe y `RevokedAt != null` → **reuse detectado**: revoca toda la `FamilyId`, audita `RefreshTokenReuseDetected` (evento crítico), 401.
   - Expirado → 401, marca revocado.
   - Válido → emite nuevo refresh token (misma `FamilyId`), revoca el actual (`Rotated`), nueva cookie, nuevo access token.
3. Password change, recovery code, logout-all, admin revoke-sessions → revocan familias completas.

### 9.3 Tokens de propósito único (mfaLoginToken, enrollmentToken, passwordChangeToken, password_reset, mfa_reset)
- JWT corto (configurable, default más corto que access token, ej. 5–10 min), claim `purpose` validado por `AuthorizationHandler` específico por endpoint.
- **One-time use**: validado contra el estado consumido de su `MfaChallenge`/recurso asociado (no reutilizable tras cumplir su propósito, aunque no haya expirado).

---

## 10. Configuración (`appsettings.json`)

```json
{
  "ConnectionStrings": { "DefaultConnection": "" },
  "Jwt": {
    "Algorithm": "HS256",
    "SigningKey": "",
    "Issuer": "",
    "Audience": "",
    "AccessTokenExpirationMinutes": 15,
    "PurposeTokenExpirationMinutes": 10,
    "RefreshTokenExpirationDays": 7,
    "RefreshTokenCookieName": "rt",
    "RefreshTokenCookieSecure": true,
    "RefreshTokenCookieSameSite": "Strict",
    "RefreshTokenCookiePath": "/api/auth/refresh"
  },
  "PasswordPolicy": {
    "MinLength": 10,
    "RequireUppercase": true,
    "RequireLowercase": true,
    "RequireDigit": true,
    "RequireSpecialChar": true
  },
  "Mfa": {
    "OtpLength": 6,
    "OtpExpirationMinutes": 5,
    "ResendCooldownSeconds": 30
  },
  "Lockout": {
    "PasswordMaxAttempts": 5,
    "MfaOtpMaxAttempts": 10,
    "Fido2MaxAttempts": 10,
    "LockoutDurationMinutes": 15
  },
  "Notifications": {
    "Email": { "Provider": "SmtpFake", "Host": "", "Port": 1025, "From": "" },
    "Sms": { "Provider": "Twilio", "AccountSid": "", "AuthToken": "", "FromNumber": "" }
  },
  "Sso": {
    "Enabled": false,
    "ComponentSpace": {
      "LicenseKey": "",
      "IdentityProviderMetadataUrl": "",
      "ServiceProviderEntityId": ""
    }
  },
  "Passkeys": { "RelyingPartyId": "", "RelyingPartyName": "" },
  "InitialAdmin": {
    "Username": "admin",
    "Email": "admin@localhost",
    "Password": "admin"
  }
}
```

---

## 11. Infraestructura transversal

- HTTPS forzado + HSTS.
- Rate limiting en `/login`, `/mfa/send`, `/password/forgot`.
- CORS restringido por configuración.
- Errores globales vía `ProblemDetails`, sin stack traces.
- Swagger solo en Development.
- Todas las fechas en UTC.
- Secrets vía user-secrets en dev; Key Vault/env vars sugerido para producción (fuera de alcance implementarlo ahora).

---

## 12. Fuera de alcance (explícito)

- Endpoints de lectura de auditoría.
- Regeneración de recovery codes vía API.
- Verificación de email de perfil al alta.
- Borrado físico de usuario (derecho al olvido / GDPR).
- TOTP (app autenticadora) — MFA es solo Email/SMS OTP + Fido2.
- Login exclusivamente por Passkey sin password previo.