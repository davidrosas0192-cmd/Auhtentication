using System.Data;
using AuthApi.Application.Abstractions;
using AuthApi.Application.Common;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;
using Microsoft.EntityFrameworkCore;

namespace AuthApi.Infrastructure.Persistence.Repositories;

internal sealed class UnitOfWork(AuthDbContext db) : IUnitOfWork
{
    public async Task<int> SaveChangesAsync(CancellationToken ct = default)
    {
        try
        {
            return await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            // Violaciones de unicidad/concurrencia (p.ej. username duplicado en una carrera) se exponen como conflicto.
            throw AppException.Conflict("La operación entra en conflicto con el estado actual de los datos. Reintente.");
        }
    }
}

internal sealed class UserRepository(AuthDbContext db) : IUserRepository
{
    public Task<User?> GetByIdAsync(Guid id, CancellationToken ct = default) =>
        db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);

    public Task<User?> GetByUsernameAsync(string username, CancellationToken ct = default) =>
        db.Users.FirstOrDefaultAsync(u => u.Username == username, ct);

    public Task<bool> UsernameExistsAsync(string username, Guid? excludeUserId, CancellationToken ct = default) =>
        db.Users.AnyAsync(u => u.Username == username && u.Id != excludeUserId, ct);

    public Task<bool> EmailExistsAsync(string email, Guid? excludeUserId, CancellationToken ct = default) =>
        db.Users.AnyAsync(u => u.Email == email && u.Id != excludeUserId, ct);

    public Task<bool> AnyAsync(CancellationToken ct = default) => db.Users.AnyAsync(ct);

    public async Task<(IReadOnlyList<User> Items, int Total)> ListAsync(UserListFilter filter, CancellationToken ct = default)
    {
        var query = db.Users.AsNoTracking().AsQueryable();
        if (!filter.IncludeInactive) query = query.Where(u => u.IsActive);
        if (filter.Roles is not null)
        {
            var roles = filter.Roles.ToArray();
            query = query.Where(u => roles.Contains(u.Role));
        }

        if (!string.IsNullOrWhiteSpace(filter.Search))
        {
            var s = filter.Search;
            query = query.Where(u => u.Username.Contains(s) || u.Email.Contains(s) || u.FirstName.Contains(s) || u.LastName.Contains(s));
        }

        var total = await query.CountAsync(ct);
        var items = await query.OrderBy(u => u.Username)
            .Skip((filter.Page - 1) * filter.PageSize).Take(filter.PageSize).ToListAsync(ct);
        return (items, total);
    }

    public void Add(User user) => db.Users.Add(user);
}

internal sealed class MfaChannelRepository(AuthDbContext db) : IMfaChannelRepository
{
    public async Task<IReadOnlyList<UserMfaChannel>> ListByUserAsync(Guid userId, CancellationToken ct = default) =>
        await db.MfaChannels.Where(c => c.UserId == userId).ToListAsync(ct);

    public Task<UserMfaChannel?> GetAsync(Guid userId, MfaChannelType type, CancellationToken ct = default) =>
        db.MfaChannels.FirstOrDefaultAsync(c => c.UserId == userId && c.ChannelType == type, ct);

    public void Add(UserMfaChannel channel) => db.MfaChannels.Add(channel);
}

internal sealed class MfaChallengeRepository(AuthDbContext db) : IMfaChallengeRepository
{
    public Task<MfaChallenge?> GetLatestAsync(Guid userId, MfaPurpose purpose, MfaChannelType? channel, CancellationToken ct = default) =>
        db.MfaChallenges
            .Where(c => c.UserId == userId && c.Purpose == purpose && (channel == null || c.ChannelType == channel))
            .OrderByDescending(c => c.CreatedAt).ThenByDescending(c => c.Id)
            .FirstOrDefaultAsync(ct);

    public void Add(MfaChallenge challenge) => db.MfaChallenges.Add(challenge);
}

internal sealed class PasskeyRepository(AuthDbContext db) : IPasskeyRepository
{
    public async Task<IReadOnlyList<UserPasskey>> ListByUserAsync(Guid userId, CancellationToken ct = default) =>
        await db.Passkeys.Where(p => p.UserId == userId).ToListAsync(ct);

    public Task<UserPasskey?> GetByUserAndCredentialAsync(Guid userId, string credentialId, CancellationToken ct = default) =>
        db.Passkeys.FirstOrDefaultAsync(p => p.UserId == userId && p.CredentialId == credentialId, ct);

    public Task<UserPasskey?> GetByIdAsync(Guid userId, Guid passkeyId, CancellationToken ct = default) =>
        db.Passkeys.FirstOrDefaultAsync(p => p.UserId == userId && p.Id == passkeyId, ct);

    public Task<bool> CredentialExistsAsync(string credentialId, CancellationToken ct = default) =>
        db.Passkeys.AnyAsync(p => p.CredentialId == credentialId, ct);

    public void Add(UserPasskey passkey) => db.Passkeys.Add(passkey);

    public void Remove(UserPasskey passkey) => db.Passkeys.Remove(passkey);
}

internal sealed class Fido2TransactionRepository(AuthDbContext db) : IFido2TransactionRepository
{
    public Task<Fido2Transaction?> GetLatestAsync(Guid userId, Fido2TransactionType type, CancellationToken ct = default) =>
        db.Fido2Transactions.Where(t => t.UserId == userId && t.Type == type)
            .OrderByDescending(t => t.CreatedAt).ThenByDescending(t => t.Id)
            .FirstOrDefaultAsync(ct);

    public void Add(Fido2Transaction transaction) => db.Fido2Transactions.Add(transaction);

    public void Remove(Fido2Transaction transaction) => db.Fido2Transactions.Remove(transaction);
}

internal sealed class RecoveryCodeRepository(AuthDbContext db) : IRecoveryCodeRepository
{
    public async Task<IReadOnlyList<RecoveryCode>> ListUnusedAsync(Guid userId, CancellationToken ct = default) =>
        await db.RecoveryCodes.Where(c => c.UserId == userId && c.UsedAt == null).ToListAsync(ct);

    public Task<int> CountUnusedAsync(Guid userId, CancellationToken ct = default) =>
        db.RecoveryCodes.CountAsync(c => c.UserId == userId && c.UsedAt == null, ct);

    public Task<bool> AnyAsync(Guid userId, CancellationToken ct = default) =>
        db.RecoveryCodes.AnyAsync(c => c.UserId == userId, ct);

    public async Task<bool> TryAddBatchAsync(Guid userId, IReadOnlyCollection<RecoveryCode> codes, CancellationToken ct = default)
    {
        // Serializable: el "NOT EXISTS + INSERT" es atómico frente a generaciones concurrentes (INV-5).
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
        if (await db.RecoveryCodes.AnyAsync(c => c.UserId == userId, ct))
            return false;

        db.RecoveryCodes.AddRange(codes);
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return true;
    }
}

internal sealed class RefreshTokenRepository(AuthDbContext db) : IRefreshTokenRepository
{
    public Task<RefreshToken?> GetByHashAsync(string tokenHash, CancellationToken ct = default) =>
        db.RefreshTokens.FirstOrDefaultAsync(t => t.TokenHash == tokenHash, ct);

    public async Task<IReadOnlyList<RefreshToken>> ListActiveByUserAsync(Guid userId, CancellationToken ct = default) =>
        await db.RefreshTokens.Where(t => t.UserId == userId && t.RevokedAt == null).ToListAsync(ct);

    public async Task<IReadOnlyList<RefreshToken>> ListActiveByFamilyAsync(Guid familyId, CancellationToken ct = default) =>
        await db.RefreshTokens.Where(t => t.FamilyId == familyId && t.RevokedAt == null).ToListAsync(ct);

    public void Add(RefreshToken token) => db.RefreshTokens.Add(token);
}

internal sealed class AuditLogRepository(AuthDbContext db) : IAuditLogRepository
{
    public void Add(AuditLog entry) => db.AuditLogs.Add(entry);
}

internal sealed class ConsumedTokenStore(AuthDbContext db) : IConsumedTokenStore
{
    public Task<bool> IsConsumedAsync(string jti, CancellationToken ct = default) =>
        db.ConsumedTokens.AsNoTracking().AnyAsync(t => t.Jti == jti, ct);

    public async Task<bool> TryConsumeAsync(ConsumedToken token, CancellationToken ct = default)
    {
        db.ConsumedTokens.Add(token);
        try
        {
            await db.SaveChangesAsync(ct);
            return true;
        }
        catch (DbUpdateException)
        {
            db.Entry(token).State = EntityState.Detached;
            // Solo se interpreta como "ya consumido" si el registro realmente existe; otro error se propaga.
            if (await db.ConsumedTokens.AsNoTracking().AnyAsync(t => t.Jti == token.Jti, ct))
                return false;
            throw;
        }
    }
}
