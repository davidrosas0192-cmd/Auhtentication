using AuthApi.Application.Abstractions;
using AuthApi.Application.Common;
using AuthApi.Domain.Entities;

namespace AuthApi.Application.Security;

public interface IPurposeTokenService
{
    /// <summary>Consume el token presentado en el header Authorization de la petición actual.</summary>
    Task ConsumeCurrentAsync(CancellationToken ct = default);

    Task ConsumeAsync(Guid userId, string jti, string purpose, DateTime expiresAt, CancellationToken ct = default);
}

public sealed class PurposeTokenService(IConsumedTokenStore store, ICurrentRequest request, TimeProvider clock) : IPurposeTokenService
{
    public Task ConsumeCurrentAsync(CancellationToken ct = default)
    {
        if (request.TokenId is null || request.TokenPurpose is null || request.TokenExpiresAt is null)
            throw AppException.Unauthorized("Token inválido.");
        return ConsumeAsync(request.RequireUserId(), request.TokenId, request.TokenPurpose, request.TokenExpiresAt.Value, ct);
    }

    public async Task ConsumeAsync(Guid userId, string jti, string purpose, DateTime expiresAt, CancellationToken ct = default)
    {
        var token = ConsumedToken.Create(jti, userId, purpose, clock.GetUtcNow().UtcDateTime, expiresAt);
        if (!await store.TryConsumeAsync(token, ct))
            throw AppException.Unauthorized("El token ya fue utilizado.");
    }
}

/// <summary>Reglas adicionales de validez de un JWT ya verificado criptográficamente (sst, estado del usuario, one-time).</summary>
public interface ITokenValidationGuard
{
    Task<bool> IsValidAsync(Guid userId, Guid securityStamp, string purpose, string jti, CancellationToken ct = default);
}

public sealed class TokenValidationGuard(
    IUserRepository users,
    ISecurityStampCache cache,
    IConsumedTokenStore consumed) : ITokenValidationGuard
{
    public async Task<bool> IsValidAsync(Guid userId, Guid securityStamp, string purpose, string jti, CancellationToken ct = default)
    {
        if (purpose != TokenPurposes.Access && await consumed.IsConsumedAsync(jti, ct))
            return false;

        if (!cache.TryGet(userId, out var entry))
        {
            var user = await users.GetByIdAsync(userId, ct);
            if (user is null) return false;
            entry = new SecurityStampEntry(user.SecurityStamp, user.IsActive);
            cache.Set(userId, entry);
        }

        return entry.IsActive && entry.Stamp == securityStamp;
    }
}
