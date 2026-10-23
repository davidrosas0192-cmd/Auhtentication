# SDD — Auth API
**Spec-Driven Development Document**
Versión: 1.0 · Estado: Aprobado para construcción

---

## 1. Intent

> Proveer un servicio de autenticación centralizado, auditable y extensible que soporte password + MFA (OTP Email/SMS + FIDO2) + SSO (preparado), con gestión segura del ciclo de vida de sesiones (JWT rotation) y administración de usuarios por rol.

---

## 2. Scope

### In-scope
- Login (password), MFA (Email/SMS OTP, FIDO2), recovery codes, forgot/reset password.
- CRUD de usuarios con baja lógica reversible.
- Emisión/rotación/revocación de JWT (access + refresh).
- SAML2 (ComponentSpace) — contrato preparado, inactivo por flag.
- Auditoría de eventos de seguridad (escritura únicamente).

### Out-of-scope
- UI / frontend.
- Autorización granular por recurso (ABAC) — solo RBAC por rol.
- Lectura de auditoría vía API.
- Regeneración de recovery codes vía API.
- Borrado físico / GDPR right-to-erasure.
- TOTP.

---

## 3. Actors & Roles

| Rol | Puede | No puede |
|---|---|---|
| `Administrator` | CRUD usuarios, asignar cualquier rol, revocar sesiones, generar/usar propios recovery codes | — |
| `UserAdmin` | CRUD usuarios con rol `User` únicamente | Asignar/cambiar roles, crear Administrator/UserAdmin |
| `User` | Login, gestionar su propio MFA/passkeys, cambiar su password | Gestionar otros usuarios |

> Diseño extensible: roles resueltos por policy (`CanManageUsers`, `CanAssignRoles`, `IsAdmin`), no hardcoded por nombre en lógica de negocio, para soportar roles futuros sin breaking changes.

---

## 4. Domain Invariants (reglas que NUNCA se violan)

| ID | Invariante |
|---|---|
| INV-1 | `User.PasswordHash` siempre requerido; no existe usuario sin password. |
| INV-2 | `IsMfaEnabled` y `IsSsoEnabled` son mutuamente excluyentes. |
| INV-3 | `IsMfaEnabled = true` solo si existe ≥1 factor (`UserMfaChannel` o `UserPasskey`) realmente verificado. |
| INV-4 | Un recovery code se usa exactamente una vez (`UsedAt` inmutable tras set). |
| INV-5 | Un lote de recovery codes se genera exactamente una vez por usuario (sin regeneración vía API). |
| INV-6 | Un refresh token revocado nunca vuelve a emitir un token hijo válido; su reuse revoca toda la `FamilyId`. |
| INV-7 | FIDO2 solo se valida como segundo factor dentro de un flujo de login ya autenticado por password; nunca como login primario único. |
| INV-8 | Password temporal (`TemporaryPassword=true`) bloquea cualquier flujo (MFA/SSO) hasta completar el cambio. |
| INV-9 | `UserAdmin` nunca puede escribir el campo `Role` de ningún usuario. |

---

## 5. Specification by Example (Gherkin-style)

### 5.1 Login — password sin MFA
```gherkin
Given un usuario con password válida, IsMfaEnabled=false, TemporaryPassword=false
When hace POST /api/auth/login con credenciales correctas
Then recibe 200 con accessToken en el body
And recibe un Set-Cookie "rt" HttpOnly, Secure, SameSite=Strict
```

### 5.2 Login — password con MFA ya configurado
```gherkin
Given un usuario con IsMfaEnabled=true y un UserMfaChannel activo
When hace login con password correcta
Then recibe un mfaLoginToken (no accessToken)
When hace POST /api/auth/mfa/send sin especificar channel
Then el sistema usa el canal con LastUsedAt más reciente
When hace POST /api/auth/mfa/verify con el código correcto
Then recibe accessToken + refreshToken (cookie)
```

### 5.3 Password temporal
```gherkin
Given un usuario con TemporaryPassword=true
When hace login con password correcta (aunque tenga MFA habilitado)
Then recibe un passwordChangeToken, NO un mfaLoginToken ni accessToken
When llama POST /api/auth/password/change-temporary con newPassword válida
Then TemporaryPassword pasa a false y el SecurityStamp rota
And el flujo continúa evaluando MFA normalmente
```

### 5.4 Reuse de refresh token (ataque)
```gherkin
Given un refreshToken válido R1, ya usado para generar R2 (R1.RevokedAt != null)
When un cliente intenta POST /api/auth/refresh con la cookie de R1
Then el sistema detecta reuse
And revoca TODA la FamilyId (incluido R2, aunque R2 esté vigente)
And escribe AuditLog Action=RefreshTokenReuseDetected
And responde 401
```

### 5.5 Recovery code usado
```gherkin
Given un usuario con MFA habilitado (Email + un Passkey activo)
When usa un recovery code válido vía POST /api/mfa/recovery-codes/use
Then el code se marca UsedAt
And UserMfaChannel.IsActive=false para todos sus canales
And UserPasskey.IsActive=false para todas sus passkeys
And todos sus RefreshToken activos quedan revocados (RevokedReason=RecoveryCodeUsed)
And el usuario recibe un token de scope limitado para reconfigurar MFA desde cero
```

### 5.6 Generación de recovery codes — ya existen
```gherkin
Given un usuario que ya tiene 8 RecoveryCode (usados o no) en BD
When llama POST /api/mfa/recovery-codes/generate
Then el sistema responde 409 Conflict
And no genera códigos nuevos
```

### 5.7 UserAdmin intentando asignar rol
```gherkin
Given un usuario autenticado con rol UserAdmin
When hace POST /api/users con body que incluye Role="Administrator"
Then el sistema ignora o rechaza el campo Role (fuerza Role="User")
And escribe AuditLog si se detecta el intento (opcional, para fase 2)
```

### 5.8 Forgot password — no revela existencia
```gherkin
Given un username que no existe en el sistema
When hace POST /api/auth/password/forgot
Then la respuesta es 200 (idéntica a cuando el usuario sí existe)
And no se envía ningún email
```

### 5.9 SSO vs MFA — exclusión mutua
```gherkin
Given un usuario con IsMfaEnabled=true
When intenta habilitar IsSsoEnabled=true
Then el dominio lanza BusinessRuleException
And la API responde 409 Conflict con mensaje explicando la exclusión mutua
```

---

## 6. API Contract Summary

| Método | Ruta | Auth | Rol |
|---|---|---|---|
| POST | `/api/auth/login` | Anónimo | — |
| POST | `/api/auth/password/change-temporary` | `passwordChangeToken` | — |
| POST | `/api/auth/password/forgot` | Anónimo | — |
| POST | `/api/auth/password/reset` | `password_reset token` | — |
| GET | `/api/auth/mfa/options` | `mfaLoginToken` | — |
| POST | `/api/auth/mfa/send` | `mfaLoginToken` | — |
| POST | `/api/auth/mfa/verify` | `mfaLoginToken` | — |
| POST | `/api/auth/mfa/fido2/options` | `mfaLoginToken` | — |
| POST | `/api/auth/mfa/fido2/verify` | `mfaLoginToken` | — |
| POST | `/api/auth/refresh` | Cookie `rt` | — |
| POST | `/api/auth/logout` | Cookie `rt` | — |
| POST | `/api/auth/logout-all` | `accessToken` | — |
| POST | `/api/mfa/channels/{type}/setup/start` | `accessToken` | — |
| POST | `/api/mfa/channels/{type}/setup/complete` | `accessToken` | — |
| POST | `/api/mfa/enrollment/finish` | `enrollmentToken` | — |
| POST | `/api/mfa/recovery-codes/generate` | `accessToken`/`enrollmentToken` | — |
| GET | `/api/mfa/recovery-codes/remaining-count` | `accessToken` | — |
| POST | `/api/mfa/recovery-codes/use` | Anónimo (requiere username+code) | — |
| POST | `/api/passkeys/register/options` | `enrollmentToken` | — |
| POST | `/api/passkeys/register/verify` | `enrollmentToken` | — |
| GET | `/api/passkeys` | `accessToken` | — |
| DELETE | `/api/passkeys/{id}` | `accessToken` | — |
| GET\|POST | `/api/saml2/*` | Condicional (`Sso:Enabled`) | — |
| POST\|GET\|PUT\|DELETE | `/api/users*` | `accessToken` | Administrator, UserAdmin* |
| PUT | `/api/users/{id}/activate` | `accessToken` | Administrator, UserAdmin |
| POST | `/api/users/{id}/revoke-sessions` | `accessToken` | Administrator, UserAdmin |
| GET | `/api/test/admin-only` | `accessToken` | Administrator |
| GET | `/api/test/user-admin-only` | `accessToken` | UserAdmin |
| GET | `/api/test/user-only` | `accessToken` | User |

*UserAdmin restringido a usuarios con `Role=User` (INV-9).

---

## 7. Non-Functional Requirements

| Categoría | Requisito |
|---|---|
| Seguridad | Argon2id para passwords; hashes SHA256 para tokens almacenados; cookies HttpOnly/Secure/SameSite=Strict |
| Seguridad | Refresh token rotation con family revocation en reuse (INV-6) |
| Seguridad | Rate limiting en endpoints de login/mfa-send/forgot-password |
| Disponibilidad | Lockout configurable, no permanente (auto-expira tras `LockoutDurationMinutes`) |
| Observabilidad | AuditLog en todo evento de seguridad crítico (ver lista en spec técnica §3.8) |
| Configurabilidad | 100% de parámetros de seguridad en `appsettings` (sin magic numbers en código) |
| Extensibilidad | Roles resueltos por policy, no por switch/if hardcodeado |
| Testabilidad | Endpoints dummy por rol para validar JWT/roles de forma aislada |

---

## 8. Open Questions (ninguna pendiente)

Todos los puntos grises de las iteraciones anteriores fueron resueltos y están reflejados en §4 (invariantes) y §5 (ejemplos). Documento cerrado para inicio de construcción.

---

## 9. Definition of Done (por módulo)

- [ ] Entidades + `DbContext` + migración inicial aplican sin error contra SQL Server.
- [ ] Seed del Administrator inicial (`InitialAdmin` config) con `TemporaryPassword=true`.
- [ ] Los 9 escenarios Gherkin de §5 tienen test de integración correspondiente.
- [ ] Swagger documenta todos los endpoints de §6 con ejemplos de request/response.
- [ ] `docker-compose.yml` levanta SQL Server + SMTP fake (MailHog/Papercut).
- [ ] Policies de autorización (`CanManageUsers`, `IsAdmin`, `CanAssignRoles`) cubren INV-9.