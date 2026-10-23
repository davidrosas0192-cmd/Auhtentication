using AuthApi.Application.Abstractions;
using AuthApi.Application.Common;
using AuthApi.Application.Options;
using AuthApi.Application.Security;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthApi.Application.Auth;

public interface IAuthService
{
    Task<AuthResult> LoginAsync(LoginRequest request, CancellationToken ct = default);
    Task<AuthResult> ChangeTemporaryPasswordAsync(ChangeTemporaryPasswordRequest request, CancellationToken ct = default);
    Task ForgotPasswordAsync(ForgotPasswordRequest request, CancellationToken ct = default);
    Task ResetPasswordAsync(ResetPasswordRequest request, CancellationToken ct = default);
    Task<AuthResult> RefreshAsync(string? refreshToken, CancellationToken ct = default);
    Task LogoutAsync(string? refreshToken, CancellationToken ct = default);
    Task LogoutAllAsync(CancellationToken ct = default);
}

public sealed class AuthService(
    IUserRepository users,
    IPasswordHasher hasher,
    PasswordPolicy passwordPolicy,
    ISessionService sessions,
    ITokenService tokens,
    IPurposeTokenService purposeTokens,
    ITokenValidationGuard tokenGuard,
    IAuditService audit,
    IUnitOfWork uow,
    ICurrentRequest request,
    IEmailSender email,
    IOptions<LockoutOptions> lockoutOptions,
    IOptions<PasswordResetOptions> resetOptions,
    IOptions<JwtOptions> jwtOptions,
    ILogger<AuthService> logger,
    TimeProvider clock) : IAuthService
{
    private const int MaxLoggedUsernameLength = 100;

    private readonly LockoutOptions _lockout = lockoutOptions.Value;

    private DateTime Now => clock.GetUtcNow().UtcDateTime;

    public async Task<AuthResult> LoginAsync(LoginRequest login, CancellationToken ct = default)
    {
        var username = login.Username.Trim();
        var user = await users.GetByUsernameAsync(username, ct);

        if (user is null)
        {
            hasher.Verify(login.Password, null);
            audit.Write(AuditAction.LoginFailed, null, nameof(User), null,
                new { username = Truncate(username), reason = "unknown_user" });
            await uow.SaveChangesAsync(ct);
            throw AppException.Unauthorized();
        }

        if (user.IsLockedOut(Now))
        {
            audit.Write(AuditAction.LoginFailed, user.Id, nameof(User), user.Id.ToString(), new { reason = "locked" });
            await uow.SaveChangesAsync(ct);
            throw AppException.Locked();
        }

        if (!hasher.Verify(login.Password, user.PasswordHash))
        {
            var locked = user.RegisterFailedPassword(_lockout.PasswordMaxAttempts, _lockout.LockoutDuration, Now);
            audit.Write(AuditAction.LoginFailed, user.Id, nameof(User), user.Id.ToString(), new { reason = "bad_password" });
            if (locked)
                audit.Write(AuditAction.AccountLocked, user.Id, nameof(User), user.Id.ToString(), new { until = user.PasswordLockedUntil });
            await uow.SaveChangesAsync(ct);
            throw locked ? AppException.Locked() : AppException.Unauthorized();
        }

        if (!user.IsActive)
        {
            audit.Write(AuditAction.LoginFailed, user.Id, nameof(User), user.Id.ToString(), new { reason = "inactive" });
            await uow.SaveChangesAsync(ct);
            throw AppException.Unauthorized();
        }

        user.ClearLockout();
        return await ContinueAfterPasswordAsync(user, ct);
    }

    public async Task<AuthResult> ChangeTemporaryPasswordAsync(ChangeTemporaryPasswordRequest change, CancellationToken ct = default)
    {
        var user = await users.GetByIdAsync(request.RequireUserId(), ct)
            ?? throw AppException.Unauthorized();
        if (!user.IsActive) throw AppException.Unauthorized();
        if (!user.TemporaryPassword)
            throw AppException.Conflict("El usuario no tiene un password temporal pendiente de cambio.");

        passwordPolicy.EnsureValid(change.NewPassword);
        if (hasher.Verify(change.NewPassword, user.PasswordHash))
            throw AppException.Validation("newPassword", "El nuevo password debe ser distinto al temporal.");

        await purposeTokens.ConsumeCurrentAsync(ct);

        user.SetPassword(hasher.Hash(change.NewPassword), temporary: false, Now);
        await sessions.RevokeAllAsync(user.Id, RevokedReason.PasswordChanged, ct);
        audit.Write(AuditAction.PasswordChanged, user.Id, nameof(User), user.Id.ToString(), new { temporary = true });

        // Continúa el flujo normal: evalúa MFA como en los pasos 6/7 de §4.1.
        return await ContinueAfterPasswordAsync(user, ct);
    }

    public async Task ForgotPasswordAsync(ForgotPasswordRequest forgot, CancellationToken ct = default)
    {
        var user = await users.GetByUsernameAsync(forgot.Username.Trim(), ct);
        if (user is not { IsActive: true }) return;

        var token = tokens.IssuePurposeToken(user, TokenPurposes.PasswordReset);
        var link = resetOptions.Value.ResetUrlTemplate.Replace("{token}", Uri.EscapeDataString(token.Token), StringComparison.Ordinal);
        var (subject, body) = NotificationTemplates.PasswordReset(link, jwtOptions.Value.PurposeTokenExpirationMinutes);

        audit.Write(AuditAction.PasswordResetRequested, user.Id, nameof(User), user.Id.ToString());
        await uow.SaveChangesAsync(ct);

        try
        {
            await email.SendAsync(user.Email, subject, body, ct);
        }
        catch (Exception ex)
        {
            // La respuesta debe ser idéntica exista o no el usuario: un fallo de envío no se expone.
            logger.LogError(ex, "No se pudo enviar el email de restablecimiento al usuario {UserId}", user.Id);
        }
    }

    public async Task ResetPasswordAsync(ResetPasswordRequest reset, CancellationToken ct = default)
    {
        var claims = await tokens.ValidateAsync(reset.Token, TokenPurposes.PasswordReset);
        if (claims is null || !await tokenGuard.IsValidAsync(claims.UserId, claims.SecurityStamp, TokenPurposes.PasswordReset, claims.Jti, ct))
            throw AppException.Unauthorized("Token inválido o expirado.");

        var user = await users.GetByIdAsync(claims.UserId, ct);
        if (user is not { IsActive: true } || user.SecurityStamp != claims.SecurityStamp)
            throw AppException.Unauthorized("Token inválido o expirado.");

        passwordPolicy.EnsureValid(reset.NewPassword);
        await purposeTokens.ConsumeAsync(user.Id, claims.Jti, TokenPurposes.PasswordReset, claims.ExpiresAt, ct);

        user.SetPassword(hasher.Hash(reset.NewPassword), temporary: false, Now);
        user.ClearLockout();
        await sessions.RevokeAllAsync(user.Id, RevokedReason.PasswordChanged, ct);
        audit.Write(AuditAction.PasswordResetCompleted, user.Id, nameof(User), user.Id.ToString());
        await uow.SaveChangesAsync(ct);
    }

    public Task<AuthResult> RefreshAsync(string? refreshToken, CancellationToken ct = default) =>
        sessions.RefreshAsync(refreshToken, ct);

    public Task LogoutAsync(string? refreshToken, CancellationToken ct = default) =>
        sessions.LogoutAsync(refreshToken, ct);

    public async Task LogoutAllAsync(CancellationToken ct = default)
    {
        await sessions.RevokeAllAsync(request.RequireUserId(), RevokedReason.LogoutAll, ct);
        await uow.SaveChangesAsync(ct);
    }

    /// <summary>Pasos 5-7 de la spec §4.1: password temporal → MFA → sesión.</summary>
    private async Task<AuthResult> ContinueAfterPasswordAsync(User user, CancellationToken ct)
    {
        AuthResult result;
        if (user.TemporaryPassword)
        {
            var token = tokens.IssuePurposeToken(user, TokenPurposes.PasswordChange);
            result = new AuthResult(new AuthResponse(AuthStatus.PasswordChangeRequired,
                PasswordChangeToken: token.Token, PurposeTokenExpiresAt: token.ExpiresAt));
        }
        else if (user.IsMfaEnabled)
        {
            var token = tokens.IssuePurposeToken(user, TokenPurposes.MfaLogin);
            result = new AuthResult(new AuthResponse(AuthStatus.MfaRequired,
                MfaLoginToken: token.Token, PurposeTokenExpiresAt: token.ExpiresAt));
        }
        else
        {
            result = await sessions.StartSessionAsync(user, ct);
            audit.Write(AuditAction.LoginSuccess, user.Id, nameof(User), user.Id.ToString(), new { method = "password" });
        }

        await uow.SaveChangesAsync(ct);
        return result;
    }

    private static string Truncate(string value) =>
        value.Length > MaxLoggedUsernameLength ? value[..MaxLoggedUsernameLength] : value;
}
