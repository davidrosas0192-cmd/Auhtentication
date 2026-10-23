using AuthApi.Application.Abstractions;
using AuthApi.Application.Auth;
using AuthApi.Application.Common;
using AuthApi.Application.Options;
using AuthApi.Application.Security;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;
using Microsoft.Extensions.Options;
using System.Text.Json;

namespace AuthApi.Application.Mfa;

public interface IMfaLoginService
{
    Task<MfaOptionsResponse> GetOptionsAsync(CancellationToken ct = default);
    Task<MfaSendResponse> SendAsync(MfaSendRequest request, CancellationToken ct = default);
    Task<AuthResult> VerifyAsync(MfaVerifyRequest request, CancellationToken ct = default);
    Task<JsonElement> CreateFido2OptionsAsync(CancellationToken ct = default);
    Task<AuthResult> VerifyFido2Async(Fido2AssertionRequest request, CancellationToken ct = default);
}

/// <summary>Segundo factor del login (spec §4.3). INV-7: solo accesible con un <c>mfaLoginToken</c> emitido tras validar el password.</summary>
public sealed class MfaLoginService(
    IUserRepository users,
    IMfaChannelRepository channels,
    IPasskeyRepository passkeys,
    IFido2TransactionRepository fido2Transactions,
    IFido2Service fido2,
    IOtpService otp,
    ISessionService sessions,
    IPurposeTokenService purposeTokens,
    IAuditService audit,
    IUnitOfWork uow,
    ICurrentRequest request,
    IOptions<MfaOptions> mfaOptions,
    IOptions<LockoutOptions> lockoutOptions,
    TimeProvider clock) : IMfaLoginService
{
    private readonly LockoutOptions _lockout = lockoutOptions.Value;

    private DateTime Now => clock.GetUtcNow().UtcDateTime;

    public async Task<MfaOptionsResponse> GetOptionsAsync(CancellationToken ct = default)
    {
        var userId = request.RequireUserId();
        var verified = await VerifiedChannelsAsync(userId, ct);
        var hasFido2 = (await passkeys.ListByUserAsync(userId, ct)).Any(p => p.IsActive);
        return new MfaOptionsResponse(
            verified.Select(c => c.ChannelType).ToArray(),
            hasFido2,
            PickDefault(verified, Now)?.ChannelType);
    }

    public async Task<MfaSendResponse> SendAsync(MfaSendRequest send, CancellationToken ct = default)
    {
        var user = await LoadActiveUserAsync(ct);
        var verified = await VerifiedChannelsAsync(user.Id, ct);

        var channel = send.Channel is { } requested
            ? verified.FirstOrDefault(c => c.ChannelType == requested)
            : PickDefault(verified, Now);
        if (channel is null)
            throw AppException.Validation("channel", "El canal solicitado no está disponible para este usuario.");

        var expiresAt = await otp.SendAsync(user, channel, MfaPurpose.Login, ct);
        return new MfaSendResponse(channel.ChannelType, expiresAt);
    }

    public async Task<AuthResult> VerifyAsync(MfaVerifyRequest verify, CancellationToken ct = default)
    {
        var user = await LoadActiveUserAsync(ct);
        var channel = await otp.VerifyAsync(user.Id, MfaPurpose.Login, null, verify.Code, ct);
        channel.RegisterUse(Now);

        return await CompleteLoginAsync(user, "mfa_otp", channel.ChannelType.ToString(), ct);
    }

    public async Task<JsonElement> CreateFido2OptionsAsync(CancellationToken ct = default)
    {
        var user = await LoadActiveUserAsync(ct);
        var active = (await passkeys.ListByUserAsync(user.Id, ct)).Where(p => p.IsActive).ToArray();
        if (active.Length == 0)
            throw AppException.Conflict("El usuario no tiene passkeys activas.");

        var options = fido2.CreateAssertionOptions(active.Select(p => p.CredentialId).ToArray());
        var now = Now;
        fido2Transactions.Add(Fido2Transaction.Create(user.Id, options.Challenge, options.Json.GetRawText(),
            Fido2TransactionType.Assertion, now.AddMinutes(mfaOptions.Value.Fido2ChallengeExpirationMinutes), now));
        await uow.SaveChangesAsync(ct);
        return options.Json;
    }

    public async Task<AuthResult> VerifyFido2Async(Fido2AssertionRequest assertion, CancellationToken ct = default)
    {
        var user = await LoadActiveUserAsync(ct);
        var now = Now;

        var tx = await fido2Transactions.GetLatestAsync(user.Id, Fido2TransactionType.Assertion, ct);
        if (tx is null || !tx.IsUsable(now))
            throw AppException.Unauthorized("No hay un desafío FIDO2 vigente.");

        if (tx.Attempts >= _lockout.Fido2MaxAttempts)
        {
            fido2Transactions.Remove(tx);
            await uow.SaveChangesAsync(ct);
            throw AppException.Locked("Demasiados intentos FIDO2 fallidos.");
        }

        UserPasskey? passkey = null;
        uint newSignCount = 0;
        try
        {
            var credentialId = fido2.GetAssertionCredentialId(assertion.AssertionResponse);
            passkey = await passkeys.GetByUserAndCredentialAsync(user.Id, credentialId, ct);
            if (passkey is { IsActive: true })
            {
                newSignCount = await fido2.CompleteAssertionAsync(tx.OptionsJson, assertion.AssertionResponse,
                    passkey.PublicKey, (uint)Math.Max(passkey.SignCount, 0), ct);
            }
            else
            {
                passkey = null;
            }
        }
        catch (Fido2VerificationException)
        {
            passkey = null;
        }

        if (passkey is null)
        {
            tx.RegisterFailure();
            if (tx.Attempts >= _lockout.Fido2MaxAttempts) fido2Transactions.Remove(tx);
            audit.Write(AuditAction.LoginFailed, user.Id, nameof(User), user.Id.ToString(), new { factor = "fido2" });
            await uow.SaveChangesAsync(ct);
            throw AppException.Unauthorized("Verificación FIDO2 fallida.");
        }

        passkey.UpdateSignCount((int)Math.Min(newSignCount, int.MaxValue));
        fido2Transactions.Remove(tx);
        return await CompleteLoginAsync(user, "fido2", null, ct);
    }

    private async Task<AuthResult> CompleteLoginAsync(User user, string method, string? channel, CancellationToken ct)
    {
        await purposeTokens.ConsumeCurrentAsync(ct);

        var session = await sessions.StartSessionAsync(user, ct);
        audit.Write(AuditAction.LoginSuccess, user.Id, nameof(User), user.Id.ToString(), new { method, channel });
        await uow.SaveChangesAsync(ct);
        return session;
    }

    private async Task<User> LoadActiveUserAsync(CancellationToken ct)
    {
        var user = await users.GetByIdAsync(request.RequireUserId(), ct);
        if (user is not { IsActive: true }) throw AppException.Unauthorized();
        return user;
    }

    private async Task<IReadOnlyList<UserMfaChannel>> VerifiedChannelsAsync(Guid userId, CancellationToken ct) =>
        (await channels.ListByUserAsync(userId, ct)).Where(c => c.IsVerifiedAndActive).ToArray();

    /// <summary>Canal con <c>LastUsedAt</c> más reciente; si ninguno se usó, el primero verificado (spec §4.3).</summary>
    private static UserMfaChannel? PickDefault(IReadOnlyList<UserMfaChannel> verified, DateTime now) =>
        verified.Where(c => !c.IsLocked(now))
            .OrderByDescending(c => c.LastUsedAt ?? DateTime.MinValue)
            .ThenBy(c => c.VerifiedAt)
            .FirstOrDefault();
}
