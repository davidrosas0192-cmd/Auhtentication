using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;

namespace AuthApi.Application.Abstractions;

public interface IUnitOfWork
{
    Task<int> SaveChangesAsync(CancellationToken ct = default);
}

public sealed record UserListFilter(int Page, int PageSize, string? Search, bool IncludeInactive, IReadOnlyCollection<string>? Roles);

public interface IUserRepository
{
    Task<User?> GetByIdAsync(Guid id, CancellationToken ct = default);
    Task<User?> GetByUsernameAsync(string username, CancellationToken ct = default);
    Task<bool> UsernameExistsAsync(string username, Guid? excludeUserId, CancellationToken ct = default);
    Task<bool> EmailExistsAsync(string email, Guid? excludeUserId, CancellationToken ct = default);
    Task<bool> AnyAsync(CancellationToken ct = default);
    Task<(IReadOnlyList<User> Items, int Total)> ListAsync(UserListFilter filter, CancellationToken ct = default);
    void Add(User user);
}

public interface IMfaChannelRepository
{
    Task<IReadOnlyList<UserMfaChannel>> ListByUserAsync(Guid userId, CancellationToken ct = default);
    Task<UserMfaChannel?> GetAsync(Guid userId, MfaChannelType type, CancellationToken ct = default);
    void Add(UserMfaChannel channel);
}

public interface IMfaChallengeRepository
{
    Task<MfaChallenge?> GetLatestAsync(Guid userId, MfaPurpose purpose, MfaChannelType? channel, CancellationToken ct = default);
    void Add(MfaChallenge challenge);
}

public interface IPasskeyRepository
{
    Task<IReadOnlyList<UserPasskey>> ListByUserAsync(Guid userId, CancellationToken ct = default);
    Task<UserPasskey?> GetByUserAndCredentialAsync(Guid userId, string credentialId, CancellationToken ct = default);
    Task<UserPasskey?> GetByIdAsync(Guid userId, Guid passkeyId, CancellationToken ct = default);
    Task<bool> CredentialExistsAsync(string credentialId, CancellationToken ct = default);
    void Add(UserPasskey passkey);
    void Remove(UserPasskey passkey);
}

public interface IFido2TransactionRepository
{
    Task<Fido2Transaction?> GetLatestAsync(Guid userId, Fido2TransactionType type, CancellationToken ct = default);
    void Add(Fido2Transaction transaction);
    void Remove(Fido2Transaction transaction);
}

public interface IRecoveryCodeRepository
{
    Task<IReadOnlyList<RecoveryCode>> ListUnusedAsync(Guid userId, CancellationToken ct = default);
    Task<int> CountUnusedAsync(Guid userId, CancellationToken ct = default);

    /// <summary>
    /// Inserta el lote solo si el usuario no tiene ningún código (usado o no). Atómico (INV-5).
    /// </summary>
    Task<bool> TryAddBatchAsync(Guid userId, IReadOnlyCollection<RecoveryCode> codes, CancellationToken ct = default);
    Task<bool> AnyAsync(Guid userId, CancellationToken ct = default);
}

public interface IRefreshTokenRepository
{
    Task<RefreshToken?> GetByHashAsync(string tokenHash, CancellationToken ct = default);
    Task<IReadOnlyList<RefreshToken>> ListActiveByUserAsync(Guid userId, CancellationToken ct = default);
    Task<IReadOnlyList<RefreshToken>> ListActiveByFamilyAsync(Guid familyId, CancellationToken ct = default);
    void Add(RefreshToken token);
}

public interface IAuditLogRepository
{
    void Add(AuditLog entry);
}

/// <summary>Registro de tokens de propósito único consumidos.</summary>
public interface IConsumedTokenStore
{
    Task<bool> IsConsumedAsync(string jti, CancellationToken ct = default);

    /// <summary>Marca el token como consumido; false si ya lo estaba (carrera o reuso).</summary>
    Task<bool> TryConsumeAsync(ConsumedToken token, CancellationToken ct = default);
}
