using System.Text.Json;
using AuthApi.Api.Infrastructure;
using AuthApi.Application.Passkeys;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AuthApi.Api.Controllers;

/// <summary>Passkeys (FIDO2) como segundo factor MFA. Nunca como login primario (INV-7).</summary>
[Route("api/passkeys")]
public sealed class PasskeysController(IPasskeyService passkeys) : ApiControllerBase
{
    /// <summary>Opciones WebAuthn de registro. Requiere <c>enrollmentToken</c>.</summary>
    [HttpPost("register/options")]
    [Authorize(Policy = Policies.MfaEnrollment)]
    [ProducesResponseType<JsonElement>(StatusCodes.Status200OK)]
    public async Task<IActionResult> RegisterOptions(CancellationToken ct) => Ok(await passkeys.CreateRegistrationOptionsAsync(ct));

    /// <summary>Verifica la atestación y registra la passkey. Requiere <c>enrollmentToken</c>.</summary>
    [HttpPost("register/verify")]
    [Authorize(Policy = Policies.MfaEnrollment)]
    [ProducesResponseType<PasskeyDto>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> RegisterVerify(RegisterPasskeyRequest request, CancellationToken ct) =>
        Ok(await passkeys.VerifyRegistrationAsync(request, ct));

    /// <summary>Lista las passkeys del usuario autenticado.</summary>
    [HttpGet]
    [ProducesResponseType<IReadOnlyList<PasskeyDto>>(StatusCodes.Status200OK)]
    public async Task<IActionResult> List(CancellationToken ct) => Ok(await passkeys.ListAsync(ct));

    /// <summary>Elimina una passkey propia. 409 si es el último factor verificado de un usuario con MFA.</summary>
    [HttpDelete("{id:guid}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Delete(Guid id, CancellationToken ct)
    {
        await passkeys.DeleteAsync(id, ct);
        return NoContent();
    }
}
