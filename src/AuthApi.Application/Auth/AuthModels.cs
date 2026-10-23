namespace AuthApi.Application.Auth;

public enum AuthStatus
{
    Authenticated,
    MfaRequired,
    PasswordChangeRequired
}

/// <summary>Cuerpo de respuesta de los flujos de autenticación. El refresh token viaja solo en cookie.</summary>
public sealed record AuthResponse(
    AuthStatus Status,
    string? AccessToken = null,
    DateTime? AccessTokenExpiresAt = null,
    string? MfaLoginToken = null,
    string? PasswordChangeToken = null,
    DateTime? PurposeTokenExpiresAt = null);

public sealed record IssuedRefreshToken(string Token, DateTime ExpiresAt);

public sealed record AuthResult(AuthResponse Body, IssuedRefreshToken? RefreshToken = null);

/// <param name="Username">Nombre de usuario (no distingue mayúsculas).</param>
/// <param name="Password">Password en texto plano.</param>
public sealed record LoginRequest(string Username, string Password);

/// <param name="NewPassword">Nuevo password; debe cumplir la política configurada.</param>
public sealed record ChangeTemporaryPasswordRequest(string NewPassword);

/// <param name="Username">Usuario cuyo password se desea recuperar.</param>
public sealed record ForgotPasswordRequest(string Username);

/// <param name="Token">Token <c>password_reset</c> recibido por email.</param>
/// <param name="NewPassword">Nuevo password.</param>
public sealed record ResetPasswordRequest(string Token, string NewPassword);
