using System.Net.Mail;
using System.Text.RegularExpressions;
using AuthApi.Application.Abstractions;
using AuthApi.Application.Auth;
using AuthApi.Application.Common;
using AuthApi.Application.Options;
using AuthApi.Application.Security;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;
using Microsoft.Extensions.Options;

namespace AuthApi.Application.Mfa;

public interface IMfaEnrollmentService
{
    Task<ChannelSetupStartResponse> StartChannelSetupAsync(MfaChannelType type, ChannelSetupStartRequest request, CancellationToken ct = default);
    Task<EnrollmentTokenResponse> CompleteChannelSetupAsync(MfaChannelType type, ChannelSetupCompleteRequest request, CancellationToken ct = default);
    Task<EnrollmentFinishResult> FinishAsync(CancellationToken ct = default);
}

/// <summary>Alta de factores MFA para un usuario ya autenticado (spec §4.4).</summary>
public sealed class MfaEnrollmentService(
    IUserRepository users,
    IMfaChannelRepository channels,
    IPasskeyRepository passkeys,
    IRecoveryCodeService recoveryCodes,
    IOtpService otp,
    ITokenService tokens,
    ISessionService sessions,
    IPurposeTokenService purposeTokens,
    IAuditService audit,
    IUnitOfWork uow,
    ICurrentRequest request,
    TimeProvider clock) : IMfaEnrollmentService
{
    private static readonly Regex E164 = new(@"^\+[1-9]\d{6,14}$", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));

    private DateTime Now => clock.GetUtcNow().UtcDateTime;

    public async Task<ChannelSetupStartResponse> StartChannelSetupAsync(MfaChannelType type, ChannelSetupStartRequest start, CancellationToken ct = default)
    {
        EnsureDefined(type);
        var user = await LoadActiveUserAsync(ct);
        if (user.IsSsoEnabled)
            throw AppException.Conflict("Un usuario con SSO habilitado no puede configurar MFA.");

        var destination = ResolveDestination(user, type, start.Destination);
        var channel = await channels.GetAsync(user.Id, type, ct);
        if (channel is { IsVerifiedAndActive: true })
            throw AppException.Conflict($"El canal {type} ya está configurado.");

        if (channel is null)
        {
            channel = UserMfaChannel.CreatePending(user.Id, type, destination, Now);
            channels.Add(channel);
        }
        else
        {
            channel.Restart(destination);
        }

        var expiresAt = await otp.SendAsync(user, channel, MfaPurpose.Enrollment, ct);
        return new ChannelSetupStartResponse(true, type, expiresAt);
    }

    public async Task<EnrollmentTokenResponse> CompleteChannelSetupAsync(MfaChannelType type, ChannelSetupCompleteRequest complete, CancellationToken ct = default)
    {
        EnsureDefined(type);
        var user = await LoadActiveUserAsync(ct);

        var channel = await otp.VerifyAsync(user.Id, MfaPurpose.Enrollment, type, complete.Code, ct);
        channel.MarkVerified(Now);

        // Si el cliente entró con un token mfa_reset (post recovery code), este paso lo reemplaza por el enrollmentToken.
        if (request.TokenPurpose == TokenPurposes.MfaReset)
            await purposeTokens.ConsumeCurrentAsync(ct);

        var token = tokens.IssuePurposeToken(user, TokenPurposes.MfaEnrollment);
        await uow.SaveChangesAsync(ct);
        return new EnrollmentTokenResponse(token.Token, token.ExpiresAt);
    }

    public async Task<EnrollmentFinishResult> FinishAsync(CancellationToken ct = default)
    {
        var user = await LoadActiveUserAsync(ct);

        var verifiedChannels = (await channels.ListByUserAsync(user.Id, ct)).Count(c => c.IsVerifiedAndActive);
        var activePasskeys = (await passkeys.ListByUserAsync(user.Id, ct)).Count(p => p.IsActive);
        var factors = verifiedChannels + activePasskeys;
        if (factors == 0)
            throw AppException.Conflict("Debe haber al menos un factor MFA verificado para finalizar el enrollment.");

        user.EnableMfa(factors, Now);
        await purposeTokens.ConsumeCurrentAsync(ct);

        // Los recovery codes se entregan una sola vez (INV-5); en re-enrollments ya existen y no se regeneran.
        var codes = await recoveryCodes.TryGenerateAsync(user.Id, ct);

        var session = await sessions.StartSessionAsync(user, ct);
        audit.Write(AuditAction.MfaEnrolled, user.Id, nameof(User), user.Id.ToString(), new { channels = verifiedChannels, passkeys = activePasskeys });
        await uow.SaveChangesAsync(ct);
        return new EnrollmentFinishResult(session, codes);
    }

    private async Task<User> LoadActiveUserAsync(CancellationToken ct)
    {
        var user = await users.GetByIdAsync(request.RequireUserId(), ct);
        if (user is not { IsActive: true }) throw AppException.Unauthorized();
        return user;
    }

    private static string ResolveDestination(User user, MfaChannelType type, string? destination)
    {
        var value = string.IsNullOrWhiteSpace(destination) ? null : destination.Trim();
        if (type == MfaChannelType.Email)
        {
            if (value is not null && !MailAddress.TryCreate(value, out _))
                throw AppException.Validation("destination", "El email no es válido.");
            return value ?? user.Email;
        }

        if (value is null || !E164.IsMatch(value))
            throw AppException.Validation("destination", "El teléfono es obligatorio para el canal Sms y debe estar en formato E.164 (+15551234567).");
        return value;
    }

    private static void EnsureDefined(MfaChannelType type)
    {
        if (!Enum.IsDefined(type))
            throw AppException.Validation("type", "Canal MFA no soportado. Use 'email' o 'sms'.");
    }
}
