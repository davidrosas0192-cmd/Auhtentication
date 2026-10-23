using AuthApi.Application.Abstractions;
using AuthApi.Application.Common;
using AuthApi.Application.Options;
using AuthApi.Application.Security;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;
using Microsoft.Extensions.Options;

namespace AuthApi.Application.Auth;

public interface ISessionService
{
    Task<AuthResult> StartSessionAsync(User user, CancellationToken ct = default);
    Task<AuthResult> RefreshAsync(string? rawToken, CancellationToken ct = default);
    Task LogoutAsync(string? rawToken, CancellationToken ct = default);

    /// <summary>Revoca todos los refresh tokens activos del usuario. No persiste: lo hace el caso de uso.</summary>
    Task RevokeAllAsync(Guid userId, RevokedReason reason, CancellationToken ct = default);
}

public sealed class SessionService(
    IRefreshTokenRepository refreshTokens,
    IUserRepository users,
    ITokenService tokens,
    IAuditService audit,
    IUnitOfWork uow,
    ICurrentRequest request,
    IOptions<JwtOptions> jwtOptions,
    TimeProvider clock) : ISessionService
{
    private readonly JwtOptions _jwt = jwtOptions.Value;

    private DateTime Now => clock.GetUtcNow().UtcDateTime;

    public Task<AuthResult> StartSessionAsync(User user, CancellationToken ct = default) =>
        Task.FromResult(IssueSession(user, Guid.NewGuid(), previous: null));

    public async Task<AuthResult> RefreshAsync(string? rawToken, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(rawToken))
            throw AppException.Unauthorized("Refresh token inválido.");

        var now = Now;
        var stored = await refreshTokens.GetByHashAsync(Hashing.Sha256(rawToken), ct)
            ?? throw AppException.Unauthorized("Refresh token inválido.");

        if (stored.IsRevoked)
        {
            // INV-6: reuse de un token ya rotado/revocado => se invalida toda la familia.
            await RevokeFamilyAsync(stored.FamilyId, RevokedReason.ReuseDetected, ct);
            audit.Write(AuditAction.RefreshTokenReuseDetected, stored.UserId, nameof(RefreshToken), stored.FamilyId.ToString());
            await uow.SaveChangesAsync(ct);
            throw AppException.Unauthorized("Refresh token inválido.");
        }

        if (stored.IsExpired(now))
        {
            stored.Revoke(RevokedReason.Expired, now, request.IpAddress);
            await uow.SaveChangesAsync(ct);
            throw AppException.Unauthorized("Refresh token expirado.");
        }

        var user = await users.GetByIdAsync(stored.UserId, ct);
        if (user is null || !user.IsActive)
        {
            await RevokeFamilyAsync(stored.FamilyId, RevokedReason.AdminRevoked, ct);
            await uow.SaveChangesAsync(ct);
            throw AppException.Unauthorized("Refresh token inválido.");
        }

        var result = IssueSession(user, stored.FamilyId, stored);
        audit.Write(AuditAction.RefreshTokenRotated, user.Id, nameof(RefreshToken), stored.FamilyId.ToString());
        await uow.SaveChangesAsync(ct);
        return result;
    }

    public async Task LogoutAsync(string? rawToken, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(rawToken)) return;

        var stored = await refreshTokens.GetByHashAsync(Hashing.Sha256(rawToken), ct);
        if (stored is null || stored.IsRevoked) return;

        stored.Revoke(RevokedReason.Logout, Now, request.IpAddress);
        audit.Write(AuditAction.RefreshTokenRevoked, stored.UserId, nameof(RefreshToken), stored.FamilyId.ToString(), new { reason = nameof(RevokedReason.Logout) });
        await uow.SaveChangesAsync(ct);
    }

    public async Task RevokeAllAsync(Guid userId, RevokedReason reason, CancellationToken ct = default)
    {
        var active = await refreshTokens.ListActiveByUserAsync(userId, ct);
        if (active.Count == 0) return;

        var now = Now;
        foreach (var token in active)
            token.Revoke(reason, now, request.IpAddress);

        audit.Write(AuditAction.RefreshTokenRevoked, request.UserId ?? userId, nameof(User), userId.ToString(),
            new { reason = reason.ToString(), count = active.Count });
    }

    private async Task RevokeFamilyAsync(Guid familyId, RevokedReason reason, CancellationToken ct)
    {
        var now = Now;
        foreach (var token in await refreshTokens.ListActiveByFamilyAsync(familyId, ct))
            token.Revoke(reason, now, request.IpAddress);
    }

    private AuthResult IssueSession(User user, Guid familyId, RefreshToken? previous)
    {
        var now = Now;
        var rawToken = SecretGenerator.OpaqueToken(_jwt.RefreshTokenBytes);
        var hash = Hashing.Sha256(rawToken);
        var expiresAt = now.AddDays(_jwt.RefreshTokenExpirationDays);

        refreshTokens.Add(RefreshToken.Create(user.Id, hash, familyId, now, expiresAt, request.IpAddress));
        previous?.Revoke(RevokedReason.Rotated, now, request.IpAddress, hash);

        var access = tokens.IssueAccessToken(user);
        return new AuthResult(
            new AuthResponse(AuthStatus.Authenticated, AccessToken: access.Token, AccessTokenExpiresAt: access.ExpiresAt),
            new IssuedRefreshToken(rawToken, expiresAt));
    }
}
