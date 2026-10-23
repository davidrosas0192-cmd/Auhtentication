using AuthApi.Application.Abstractions;
using AuthApi.Application.Auth;
using AuthApi.Application.Common;
using AuthApi.Application.Options;
using AuthApi.Application.Security;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;
using Microsoft.Extensions.Options;

namespace AuthApi.Application.Mfa;

public interface IRecoveryCodeService
{
    /// <summary>Genera el lote único (INV-5). Devuelve <c>null</c> si ya existían códigos. No persiste auditoría: lo hace el llamador.</summary>
    Task<IReadOnlyList<string>?> TryGenerateAsync(Guid userId, CancellationToken ct = default);

    Task<RecoveryCodesResponse> GenerateAsync(CancellationToken ct = default);
    Task<RemainingRecoveryCodesResponse> GetRemainingAsync(CancellationToken ct = default);
    Task<MfaResetResponse> UseAsync(UseRecoveryCodeRequest request, CancellationToken ct = default);
}

public sealed class RecoveryCodeService(
    IRecoveryCodeRepository codes,
    IUserRepository users,
    IMfaChannelRepository channels,
    IPasskeyRepository passkeys,
    IPasswordHasher hasher,
    ISessionService sessions,
    ITokenService tokens,
    IAuditService audit,
    IUnitOfWork uow,
    ICurrentRequest request,
    IOptions<MfaOptions> mfaOptions,
    IOptions<LockoutOptions> lockoutOptions,
    TimeProvider clock) : IRecoveryCodeService
{
    private readonly MfaOptions _mfa = mfaOptions.Value;
    private readonly LockoutOptions _lockout = lockoutOptions.Value;

    private DateTime Now => clock.GetUtcNow().UtcDateTime;

    public async Task<IReadOnlyList<string>?> TryGenerateAsync(Guid userId, CancellationToken ct = default)
    {
        var now = Now;
        var plain = new HashSet<string>();
        while (plain.Count < _mfa.RecoveryCodeCount)
            plain.Add(SecretGenerator.Digits(_mfa.RecoveryCodeLength));

        var entities = plain.Select(c => RecoveryCode.Create(userId, Hashing.HashCode(userId, c), now)).ToArray();
        if (!await codes.TryAddBatchAsync(userId, entities, ct))
            return null;

        audit.Write(AuditAction.RecoveryCodesGenerated, userId, nameof(User), userId.ToString(), new { count = entities.Length });
        return plain.ToArray();
    }

    public async Task<RecoveryCodesResponse> GenerateAsync(CancellationToken ct = default)
    {
        var userId = request.RequireUserId();
        var generated = await TryGenerateAsync(userId, ct)
            ?? throw AppException.Conflict("Los recovery codes ya fueron generados y no pueden regenerarse.");
        await uow.SaveChangesAsync(ct);
        return new RecoveryCodesResponse(generated);
    }

    public async Task<RemainingRecoveryCodesResponse> GetRemainingAsync(CancellationToken ct = default) =>
        new(await codes.CountUnusedAsync(request.RequireUserId(), ct));

    public async Task<MfaResetResponse> UseAsync(UseRecoveryCodeRequest use, CancellationToken ct = default)
    {
        var now = Now;
        var user = await users.GetByUsernameAsync(use.Username.Trim(), ct);
        if (user is null)
        {
            hasher.Verify(use.Code, null);
            throw AppException.Unauthorized("Credenciales inválidas.");
        }

        // INV-8: un password temporal bloquea cualquier flujo hasta completar el cambio.
        if (!user.IsActive || user.TemporaryPassword)
            throw AppException.Unauthorized("Credenciales inválidas.");
        if (user.IsLockedOut(now))
            throw AppException.Locked();

        var candidate = Hashing.HashCode(user.Id, use.Code.Trim());
        var match = (await codes.ListUnusedAsync(user.Id, ct)).FirstOrDefault(c => Hashing.FixedEquals(c.CodeHash, candidate));
        if (match is null)
        {
            var locked = user.RegisterFailedPassword(_lockout.PasswordMaxAttempts, _lockout.LockoutDuration, now);
            audit.Write(AuditAction.LoginFailed, user.Id, nameof(User), user.Id.ToString(), new { factor = "recovery_code" });
            if (locked)
                audit.Write(AuditAction.AccountLocked, user.Id, nameof(User), user.Id.ToString(), new { until = user.PasswordLockedUntil });
            await uow.SaveChangesAsync(ct);
            throw locked ? AppException.Locked() : AppException.Unauthorized("Credenciales inválidas.");
        }

        match.MarkUsed(now);
        user.ClearLockout();

        foreach (var channel in (await channels.ListByUserAsync(user.Id, ct)).Where(c => c.IsActive))
        {
            channel.Deactivate();
            audit.Write(AuditAction.MfaChannelDisabled, user.Id, nameof(UserMfaChannel), channel.Id.ToString(), new { reason = "recovery_code_used" });
        }

        foreach (var passkey in await passkeys.ListByUserAsync(user.Id, ct))
            passkey.Deactivate();

        // INV-3: sin factores verificados MFA queda deshabilitado hasta reconfigurarlo.
        user.DisableMfa(now);
        user.RotateSecurityStamp();
        await sessions.RevokeAllAsync(user.Id, RevokedReason.RecoveryCodeUsed, ct);
        audit.Write(AuditAction.RecoveryCodeUsed, user.Id, nameof(RecoveryCode), match.Id.ToString());

        var token = tokens.IssuePurposeToken(user, TokenPurposes.MfaReset);
        await uow.SaveChangesAsync(ct);
        return new MfaResetResponse(token.Token, token.ExpiresAt);
    }
}
