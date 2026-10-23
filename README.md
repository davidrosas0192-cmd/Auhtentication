# Auth API

Servicio de autenticación centralizado: password (Argon2id) + MFA (OTP Email/SMS, FIDO2/passkeys) + SSO SAML2 (contrato preparado, inactivo), rotación de JWT con detección de reuse y gestión de usuarios por rol.

- Especificación: [docs_auth-api.sdd.md](docs_auth-api.sdd.md) (SDD) y [docs_auth-api-spec.md](docs_auth-api-spec.md) (spec técnica).
- **Guía de uso (flujos con `curl`, errores, configuración):** [docs_auth-api-usage-guide.md](docs_auth-api-usage-guide.md).
- Stack: .NET 10 (LTS), ASP.NET Core, EF Core + SQL Server, FluentValidation, FIDO2NetLib, MailKit.

## Arquitectura

```
src/
 ├── AuthApi.Domain/                    Entidades con invariantes (INV-1…INV-4, INV-6), enums, BusinessRuleException
 ├── AuthApi.Application/               Casos de uso, DTOs, validators, puertos (interfaces), RoleCatalog, opciones tipadas
 ├── AuthApi.Infrastructure/            EF Core, repositorios, Argon2id, JWT, SMTP/SMS, FIDO2, SAML (stub)
 ├── AuthApi.Infrastructure.Migrations/ Migraciones EF Core
 └── AuthApi.Api/                       Controllers, policies, ProblemDetails, rate limiting, Swagger, Program.cs
tests/
 ├── AuthApi.UnitTests/                 Dominio, política de passwords, roles, hashing
 └── AuthApi.IntegrationTests/          Escenarios Gherkin del SDD §5 sobre la API real (SQLite en memoria)
```

Dependencias: `Api → Application ← Infrastructure`, `Application → Domain`. Las interfaces viven en `Application`; las implementaciones en `Infrastructure`.

## Puesta en marcha

Requisitos: .NET 10 SDK y Docker.

```bash
cp .env.example .env            # defina SA_PASSWORD (y SQLSERVER_PORT si el 1433 está ocupado)
docker compose up -d            # SQL Server 2022 + SMTP fake (bandeja en http://localhost:8025)

# Secretos locales (nunca en el repo)
dotnet user-secrets --project src/AuthApi.Api set "ConnectionStrings:DefaultConnection" \
  "Server=localhost,1433;Database=AuthDb;User Id=sa;Password=<SA_PASSWORD>;TrustServerCertificate=True"
dotnet user-secrets --project src/AuthApi.Api set "Jwt:SigningKey" "$(openssl rand -base64 48)"

dotnet run --project src/AuthApi.Api --launch-profile https
```

En `Development` la API aplica la migración al arrancar, siembra el Administrator inicial y expone Swagger en `/swagger`.

**Primer login:** `admin` / `admin` devuelve un `passwordChangeToken` (password temporal, INV-8). Llame a `POST /api/auth/password/change-temporary` para establecer el definitivo. Fuera de `Development` la API **se niega a sembrar** el admin si `InitialAdmin:Password` sigue siendo el valor por defecto.

Los OTP por SMS usan el proveedor `Log` en `Development` (escribe el código en el log); en producción configure `Notifications:Sms` (Twilio).

## Tests

```bash
dotnet test AuthApi.sln
```

Los 9 escenarios del SDD §5 tienen test de integración (`LoginTests`, `RefreshTokenTests`, `MfaEnrollmentAndRecoveryTests`, `UserManagementTests`, `PasswordResetAndAuthorizationTests`), además de lockout, one-time tokens, aislamiento por propósito de token, roles, etc.

## Migraciones

```bash
Jwt__SigningKey=design-time-only-key-design-time-only-key \
dotnet ef migrations add <Nombre> \
  --project src/AuthApi.Infrastructure.Migrations --startup-project src/AuthApi.Api \
  --output-dir Migrations
```

## Configuración

Todos los parámetros de seguridad están en `appsettings.json` (sección por componente: `Jwt`, `PasswordPolicy`, `Argon2`, `Mfa`, `Lockout`, `RateLimiting`, `Cors`, `Notifications`, `Sso`, `Passkeys`, `InitialAdmin`) y se validan al arrancar. Secretos por user-secrets/variables de entorno (`Jwt__SigningKey`, `ConnectionStrings__DefaultConnection`, …).

## Dónde se garantiza cada invariante

| Invariante | Implementación |
|---|---|
| INV-1 password siempre requerido | `User.Create` / `User.SetPassword` (dominio) + columna `NOT NULL` |
| INV-2 MFA ⊕ SSO | `User.EnableMfa` / `User.EnableSso` → `BusinessRuleException` → HTTP 409 |
| INV-3 MFA solo con ≥1 factor verificado | `User.EnableMfa(factorCount)`, `PasskeyService.DeleteAsync`, `RecoveryCodeService` (deshabilita MFA al desactivar factores) |
| INV-4 recovery code de un solo uso | `RecoveryCode.MarkUsed` (dominio) |
| INV-5 un único lote de recovery codes | `RecoveryCodeRepository.TryAddBatchAsync` (transacción serializable "NOT EXISTS + INSERT") |
| INV-6 reuse revoca la familia | `SessionService.RefreshAsync` + `RefreshToken.Revoke` inmutable |
| INV-7 FIDO2 solo como 2º factor | Los endpoints `fido2/*` exigen `mfaLoginToken`, emitido solo tras validar el password |
| INV-8 password temporal bloquea todo | `AuthService` (emite solo `passwordChangeToken`), `RecoveryCodeService`, no hay access token posible |
| INV-9 UserAdmin nunca escribe `Role` | `RoleCatalog` (capacidad `AssignRoles`) consultado por `UserService` |

Seguridad por defecto: `DefaultPolicy`/`FallbackPolicy` exigen un access token (`purpose=access`); cada endpoint que acepta otro token de propósito lo declara explícitamente. Los tokens de propósito único se registran en `ConsumedTokens` (PK sobre `jti`: atómico ante concurrencia).

## Decisiones y desviaciones respecto a la spec

- **Cookie `rt` con `Path=/api/auth`** (la spec dice `/api/auth/refresh`): con ese path el navegador no enviaría la cookie a `/api/auth/logout`. Es configurable (`Jwt:RefreshTokenCookiePath`).
- **Tabla `ConsumedTokens`** (no está en la spec): implementa el one-time use de los tokens de propósito (§9.3) de forma uniforme y atómica.
- **Columnas adicionales**: `Fido2Transaction.OptionsJson` (la librería necesita las opciones originales para verificar) y `Fido2Transaction.Attempts` (para `Fido2MaxAttempts`).
- **Longitudes de columnas hash** (`TokenHash`, `CodeHash`) acotadas a 64 en vez de `nvarchar(max)` para poder indexarlas (`TokenHash` es único y se consulta en cada refresh). Los OTP y recovery codes se hashean con SHA-256 **con sal por entidad** (códigos cortos).
- **SAML2**: el contrato (`/api/saml2/*`) y el flag `Sso:Enabled` existen (503 mientras está inactivo). La integración real con ComponentSpace requiere licencia comercial: con el flag activo responde 501 hasta registrar una implementación de `ISamlService`.
- **SMTP fake**: se usa Mailpit (imagen multi-arch, equivalente a MailHog/Papercut).
- **Acciones de auditoría extra**: `PasskeyRegistered`, `PasskeyRemoved`. **Motivos de revocación extra**: `Expired`, `UserDeactivated`.
- **Recovery codes y lockout**: `recovery-codes/use` es anónimo (username + code), por lo que los intentos fallidos cuentan para el lockout de la cuenta y el endpoint está bajo rate limiting.
- **Create user**: el usuario nace con `TemporaryPassword=true`; si no se envía password el servidor genera uno y lo devuelve una única vez.

## Limitaciones conocidas

- La ceremonia FIDO2 completa (atestación/aserción reales) no está cubierta por tests automáticos: requiere un autenticador. Sí se prueba el cableado, las opciones y el rechazo de respuestas inválidas.
- No hay job de limpieza de filas expiradas (`ConsumedTokens`, `MfaChallenges`, `Fido2Transactions`).
- Rate limiting y caché de `SecurityStamp` son en memoria (por instancia); en despliegues multi-instancia la invalidación del stamp local es inmediata, y en otros nodos tarda hasta `Jwt:SecurityStampCacheSeconds`.
