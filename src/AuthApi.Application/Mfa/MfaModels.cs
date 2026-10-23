using System.Text.Json;
using AuthApi.Application.Auth;
using AuthApi.Domain.Enums;

namespace AuthApi.Application.Mfa;

public sealed record MfaOptionsResponse(IReadOnlyList<MfaChannelType> AvailableChannels, bool HasFido2, MfaChannelType? DefaultChannel);

/// <param name="Channel">Canal a usar; si se omite se usa el de uso más reciente.</param>
public sealed record MfaSendRequest(MfaChannelType? Channel);

public sealed record MfaSendResponse(MfaChannelType Channel, DateTime ExpiresAt);

/// <param name="Code">Código OTP recibido.</param>
public sealed record MfaVerifyRequest(string Code);

/// <param name="AssertionResponse">Respuesta <c>AuthenticatorAssertionRawResponse</c> producida por el navegador.</param>
public sealed record Fido2AssertionRequest(JsonElement AssertionResponse);

/// <param name="Destination">Email o teléfono (E.164) del canal. Opcional en Email (por defecto el email del perfil), obligatorio en Sms.</param>
public sealed record ChannelSetupStartRequest(string? Destination);

public sealed record ChannelSetupStartResponse(bool Pending, MfaChannelType Channel, DateTime ExpiresAt);

/// <param name="Code">Código OTP recibido en el canal.</param>
public sealed record ChannelSetupCompleteRequest(string Code);

public sealed record EnrollmentTokenResponse(string EnrollmentToken, DateTime ExpiresAt);

/// <summary>Cierre del enrollment: sesión normal y, solo la primera vez, los recovery codes en texto plano.</summary>
public sealed record EnrollmentFinishResponse(
    AuthStatus Status,
    string? AccessToken,
    DateTime? AccessTokenExpiresAt,
    IReadOnlyList<string>? RecoveryCodes);

public sealed record EnrollmentFinishResult(AuthResult Auth, IReadOnlyList<string>? RecoveryCodes);

public sealed record RecoveryCodesResponse(IReadOnlyList<string> RecoveryCodes);

public sealed record RemainingRecoveryCodesResponse(int Remaining);

public sealed record UseRecoveryCodeRequest(string Username, string Code);

public sealed record MfaResetResponse(string MfaResetToken, DateTime ExpiresAt);
