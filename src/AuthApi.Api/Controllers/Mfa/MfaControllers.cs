using System.Text.Json;
using AuthApi.Api.Infrastructure;
using AuthApi.Application.Auth;
using AuthApi.Application.Mfa;
using AuthApi.Domain.Enums;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace AuthApi.Api.Controllers;

/// <summary>Segundo factor del login. Requiere el <c>mfaLoginToken</c> emitido tras validar el password.</summary>
[Route("api/auth/mfa")]
[Authorize(Policy = Policies.MfaLogin)]
public sealed class MfaLoginController(IMfaLoginService mfa) : ApiControllerBase
{
    /// <summary>Canales disponibles, si hay passkeys y el canal por defecto.</summary>
    [HttpGet("options")]
    [ProducesResponseType<MfaOptionsResponse>(StatusCodes.Status200OK)]
    public async Task<IActionResult> Options(CancellationToken ct) => Ok(await mfa.GetOptionsAsync(ct));

    /// <summary>Envía un OTP por el canal indicado (o el de uso más reciente).</summary>
    [HttpPost("send")]
    [EnableRateLimiting(RateLimitPolicies.MfaSend)]
    [ProducesResponseType<MfaSendResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    public async Task<IActionResult> Send(MfaSendRequest request, CancellationToken ct) => Ok(await mfa.SendAsync(request, ct));

    /// <summary>Valida el OTP y emite access token + refresh token (cookie).</summary>
    [HttpPost("verify")]
    [ProducesResponseType<AuthResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status423Locked)]
    public async Task<IActionResult> Verify(MfaVerifyRequest request, CancellationToken ct) =>
        Respond(await mfa.VerifyAsync(request, ct));

    /// <summary>Opciones WebAuthn (assertion) para validar una passkey como segundo factor.</summary>
    [HttpPost("fido2/options")]
    [EnableRateLimiting(RateLimitPolicies.MfaSend)]
    [ProducesResponseType<JsonElement>(StatusCodes.Status200OK)]
    public async Task<IActionResult> Fido2Options(CancellationToken ct) => Ok(await mfa.CreateFido2OptionsAsync(ct));

    /// <summary>Valida la aserción WebAuthn y emite access token + refresh token (cookie).</summary>
    [HttpPost("fido2/verify")]
    [ProducesResponseType<AuthResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Fido2Verify(Fido2AssertionRequest request, CancellationToken ct) =>
        Respond(await mfa.VerifyFido2Async(request, ct));
}

/// <summary>Alta de factores MFA para usuarios ya autenticados.</summary>
[Route("api/mfa")]
public sealed class MfaEnrollmentController(IMfaEnrollmentService enrollment) : ApiControllerBase
{
    /// <summary>Inicia la configuración de un canal (<c>email</c> | <c>sms</c>) y envía el OTP de verificación.</summary>
    [HttpPost("channels/{type}/setup/start")]
    [Authorize(Policy = Policies.AccessOrMfaReset)]
    [EnableRateLimiting(RateLimitPolicies.MfaSend)]
    [ProducesResponseType<ChannelSetupStartResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Start(MfaChannelType type, ChannelSetupStartRequest request, CancellationToken ct) =>
        Ok(await enrollment.StartChannelSetupAsync(type, request, ct));

    /// <summary>Verifica el OTP, activa el canal y emite el <c>enrollmentToken</c>.</summary>
    [HttpPost("channels/{type}/setup/complete")]
    [Authorize(Policy = Policies.AccessOrMfaReset)]
    [ProducesResponseType<EnrollmentTokenResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Complete(MfaChannelType type, ChannelSetupCompleteRequest request, CancellationToken ct) =>
        Ok(await enrollment.CompleteChannelSetupAsync(type, request, ct));

    /// <summary>Cierra el enrollment: habilita MFA, entrega los recovery codes (solo la primera vez) y emite sesión normal.</summary>
    [HttpPost("enrollment/finish")]
    [Authorize(Policy = Policies.MfaEnrollment)]
    [ProducesResponseType<EnrollmentFinishResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Finish(CancellationToken ct)
    {
        var result = await enrollment.FinishAsync(ct);
        SetRefreshCookie(result.Auth);
        var body = result.Auth.Body;
        return Ok(new EnrollmentFinishResponse(body.Status, body.AccessToken, body.AccessTokenExpiresAt, result.RecoveryCodes));
    }
}

[Route("api/mfa/recovery-codes")]
public sealed class RecoveryCodesController(IRecoveryCodeService recoveryCodes) : ApiControllerBase
{
    /// <summary>Genera el lote único de recovery codes (texto plano una sola vez). 409 si ya existen.</summary>
    [HttpPost("generate")]
    [Authorize(Policy = Policies.AccessOrEnrollment)]
    [ProducesResponseType<RecoveryCodesResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Generate(CancellationToken ct) => Ok(await recoveryCodes.GenerateAsync(ct));

    /// <summary>Cantidad de recovery codes sin usar.</summary>
    [HttpGet("remaining-count")]
    [ProducesResponseType<RemainingRecoveryCodesResponse>(StatusCodes.Status200OK)]
    public async Task<IActionResult> Remaining(CancellationToken ct) => Ok(await recoveryCodes.GetRemainingAsync(ct));

    /// <summary>Usa un recovery code: desactiva factores MFA, revoca sesiones y emite un token <c>mfa_reset</c>.</summary>
    [HttpPost("use")]
    [AllowAnonymous]
    [EnableRateLimiting(RateLimitPolicies.Login)]
    [ProducesResponseType<MfaResetResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status423Locked)]
    public async Task<IActionResult> Use(UseRecoveryCodeRequest request, CancellationToken ct) =>
        Ok(await recoveryCodes.UseAsync(request, ct));
}
