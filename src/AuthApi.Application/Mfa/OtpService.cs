using AuthApi.Application.Abstractions;
using AuthApi.Application.Common;
using AuthApi.Application.Options;
using AuthApi.Application.Security;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthApi.Application.Mfa;

/// <summary>Emisión y verificación de OTP, compartidas por login MFA y enrollment.</summary>
public interface IOtpService
{
    /// <summary>Genera el challenge, entrega el OTP por el canal y persiste. Devuelve la expiración.</summary>
    Task<DateTime> SendAsync(User user, UserMfaChannel channel, MfaPurpose purpose, CancellationToken ct = default);

    /// <summary>
    /// Verifica el OTP. En fallo persiste contadores/bloqueos y lanza; en éxito consume el challenge
    /// (sin persistir: lo hace el caso de uso) y devuelve el canal.
    /// </summary>
    Task<UserMfaChannel> VerifyAsync(Guid userId, MfaPurpose purpose, MfaChannelType? channelType, string code, CancellationToken ct = default);
}

public sealed class OtpService(
    IMfaChannelRepository channels,
    IMfaChallengeRepository challenges,
    IEmailSender email,
    ISmsSender sms,
    IAuditService audit,
    IUnitOfWork uow,
    IOptions<MfaOptions> mfaOptions,
    IOptions<LockoutOptions> lockoutOptions,
    ILogger<OtpService> logger,
    TimeProvider clock) : IOtpService
{
    private readonly MfaOptions _mfa = mfaOptions.Value;
    private readonly LockoutOptions _lockout = lockoutOptions.Value;

    private DateTime Now => clock.GetUtcNow().UtcDateTime;

    public async Task<DateTime> SendAsync(User user, UserMfaChannel channel, MfaPurpose purpose, CancellationToken ct = default)
    {
        var now = Now;
        if (channel.IsLocked(now))
            throw AppException.Locked("El canal está bloqueado temporalmente por demasiados intentos fallidos.");

        var latest = await challenges.GetLatestAsync(user.Id, purpose, channel.ChannelType, ct);
        if (latest is not null && latest.CreatedAt.AddSeconds(_mfa.ResendCooldownSeconds) > now)
            throw AppException.TooManyRequests("Espere unos segundos antes de solicitar un nuevo código.");

        var id = Guid.CreateVersion7();
        var code = SecretGenerator.Digits(_mfa.OtpLength);
        var challenge = MfaChallenge.Create(id, user.Id, channel.ChannelType, purpose,
            Hashing.HashCode(id, code), now.AddMinutes(_mfa.OtpExpirationMinutes), now);

        await DeliverAsync(channel, code, purpose, ct);

        challenges.Add(challenge);
        await uow.SaveChangesAsync(ct);
        return challenge.ExpiresAt;
    }

    public async Task<UserMfaChannel> VerifyAsync(Guid userId, MfaPurpose purpose, MfaChannelType? channelType, string code, CancellationToken ct = default)
    {
        var now = Now;
        var challenge = await challenges.GetLatestAsync(userId, purpose, channelType, ct);
        if (challenge is null || !challenge.IsUsable(now))
            throw AppException.Unauthorized("Código inválido o expirado.");

        var channel = await channels.GetAsync(userId, challenge.ChannelType, ct);
        if (channel is null || (purpose == MfaPurpose.Login && !channel.IsVerifiedAndActive))
            throw AppException.Unauthorized("Código inválido o expirado.");
        if (channel.IsLocked(now))
            throw AppException.Locked("El canal está bloqueado temporalmente por demasiados intentos fallidos.");

        challenge.RegisterAttempt();
        var valid = Hashing.FixedEquals(challenge.CodeHash, Hashing.HashCode(challenge.Id, code));
        if (valid)
        {
            challenge.Consume(now);
            return channel;
        }

        var locked = channel.RegisterFailedAttempt(_lockout.MfaOtpMaxAttempts, _lockout.LockoutDuration, now);
        if (locked || challenge.Attempts >= _lockout.MfaOtpMaxAttempts)
            challenge.Consume(now);

        if (purpose == MfaPurpose.Login)
            audit.Write(AuditAction.LoginFailed, userId, nameof(UserMfaChannel), channel.Id.ToString(), new { factor = "otp", channel = channel.ChannelType.ToString() });
        if (locked)
            audit.Write(AuditAction.AccountLocked, userId, nameof(UserMfaChannel), channel.Id.ToString(), new { factor = "otp", until = channel.LockedUntil });

        await uow.SaveChangesAsync(ct);
        throw locked
            ? AppException.Locked("El canal está bloqueado temporalmente por demasiados intentos fallidos.")
            : AppException.Unauthorized("Código inválido o expirado.");
    }

    private async Task DeliverAsync(UserMfaChannel channel, string code, MfaPurpose purpose, CancellationToken ct)
    {
        try
        {
            if (channel.ChannelType == MfaChannelType.Email)
            {
                var (subject, body) = NotificationTemplates.Otp(code, _mfa.OtpExpirationMinutes,
                    purpose == MfaPurpose.Login ? "inicio de sesión" : "configuración MFA");
                await email.SendAsync(channel.Destination, subject, body, ct);
            }
            else
            {
                await sms.SendAsync(channel.Destination, NotificationTemplates.OtpSms(code, _mfa.OtpExpirationMinutes), ct);
            }
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Fallo al enviar OTP por {Channel} al usuario {UserId}", channel.ChannelType, channel.UserId);
            throw AppException.ServiceUnavailable("No se pudo enviar el código de verificación. Intente nuevamente.");
        }
    }
}
