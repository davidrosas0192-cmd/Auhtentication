using System.Text.Json;
using AuthApi.Application.Abstractions;
using AuthApi.Application.Common;
using AuthApi.Application.Options;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;
using Microsoft.Extensions.Options;

namespace AuthApi.Application.Passkeys;

/// <param name="DeviceName">Nombre del dispositivo asignado por el usuario.</param>
/// <param name="AttestationResponse">Respuesta <c>AuthenticatorAttestationRawResponse</c> producida por el navegador.</param>
public sealed record RegisterPasskeyRequest(string DeviceName, JsonElement AttestationResponse);

public sealed record PasskeyDto(Guid Id, string DeviceName, bool IsActive, DateTime CreatedAt);

public interface IPasskeyService
{
    Task<JsonElement> CreateRegistrationOptionsAsync(CancellationToken ct = default);
    Task<PasskeyDto> VerifyRegistrationAsync(RegisterPasskeyRequest request, CancellationToken ct = default);
    Task<IReadOnlyList<PasskeyDto>> ListAsync(CancellationToken ct = default);
    Task DeleteAsync(Guid passkeyId, CancellationToken ct = default);
}

public sealed class PasskeyService(
    IUserRepository users,
    IPasskeyRepository passkeys,
    IMfaChannelRepository channels,
    IFido2TransactionRepository transactions,
    IFido2Service fido2,
    IAuditService audit,
    IUnitOfWork uow,
    ICurrentRequest request,
    IOptions<MfaOptions> mfaOptions,
    TimeProvider clock) : IPasskeyService
{
    private DateTime Now => clock.GetUtcNow().UtcDateTime;

    public async Task<JsonElement> CreateRegistrationOptionsAsync(CancellationToken ct = default)
    {
        var user = await LoadActiveUserAsync(ct);
        var existing = (await passkeys.ListByUserAsync(user.Id, ct)).Select(p => p.CredentialId).ToArray();
        var options = fido2.CreateRegistrationOptions(user.Id, user.Username, $"{user.FirstName} {user.LastName}".Trim(), existing);

        var now = Now;
        transactions.Add(Fido2Transaction.Create(user.Id, options.Challenge, options.Json.GetRawText(),
            Fido2TransactionType.Registration, now.AddMinutes(mfaOptions.Value.Fido2ChallengeExpirationMinutes), now));
        await uow.SaveChangesAsync(ct);
        return options.Json;
    }

    public async Task<PasskeyDto> VerifyRegistrationAsync(RegisterPasskeyRequest register, CancellationToken ct = default)
    {
        var user = await LoadActiveUserAsync(ct);
        var now = Now;

        var tx = await transactions.GetLatestAsync(user.Id, Fido2TransactionType.Registration, ct);
        if (tx is null || !tx.IsUsable(now))
            throw AppException.Validation("No hay una ceremonia de registro vigente. Solicite nuevas opciones.");

        // El challenge es de un solo uso: se descarta tanto si la verificación prospera como si falla.
        transactions.Remove(tx);

        Fido2Credential credential;
        try
        {
            credential = await fido2.CompleteRegistrationAsync(tx.OptionsJson, register.AttestationResponse,
                async id => !await passkeys.CredentialExistsAsync(id, ct), ct);
        }
        catch (Fido2VerificationException ex)
        {
            await uow.SaveChangesAsync(ct);
            throw AppException.Validation("attestationResponse", ex.Message);
        }

        var passkey = UserPasskey.Create(user.Id, register.DeviceName.Trim(), credential.CredentialId, credential.PublicKey,
            (int)Math.Min(credential.SignCount, int.MaxValue), now);
        passkeys.Add(passkey);
        audit.Write(AuditAction.PasskeyRegistered, user.Id, nameof(UserPasskey), passkey.Id.ToString(), new { passkey.DeviceName });
        await uow.SaveChangesAsync(ct);
        return ToDto(passkey);
    }

    public async Task<IReadOnlyList<PasskeyDto>> ListAsync(CancellationToken ct = default) =>
        (await passkeys.ListByUserAsync(request.RequireUserId(), ct)).OrderBy(p => p.CreatedAt).Select(ToDto).ToArray();

    public async Task DeleteAsync(Guid passkeyId, CancellationToken ct = default)
    {
        var user = await LoadActiveUserAsync(ct);
        var passkey = await passkeys.GetByIdAsync(user.Id, passkeyId, ct)
            ?? throw AppException.NotFound("Passkey no encontrada.");

        if (user.IsMfaEnabled && passkey.IsActive)
        {
            // INV-3: no se puede dejar MFA habilitado sin ningún factor verificado.
            var otherPasskeys = (await passkeys.ListByUserAsync(user.Id, ct)).Count(p => p.IsActive && p.Id != passkey.Id);
            var verifiedChannels = (await channels.ListByUserAsync(user.Id, ct)).Count(c => c.IsVerifiedAndActive);
            if (otherPasskeys + verifiedChannels == 0)
                throw AppException.Conflict("No se puede eliminar el último factor MFA verificado.");
        }

        passkeys.Remove(passkey);
        audit.Write(AuditAction.PasskeyRemoved, user.Id, nameof(UserPasskey), passkey.Id.ToString(), new { passkey.DeviceName });
        await uow.SaveChangesAsync(ct);
    }

    private async Task<User> LoadActiveUserAsync(CancellationToken ct)
    {
        var user = await users.GetByIdAsync(request.RequireUserId(), ct);
        if (user is not { IsActive: true }) throw AppException.Unauthorized();
        return user;
    }

    private static PasskeyDto ToDto(UserPasskey p) => new(p.Id, p.DeviceName, p.IsActive, p.CreatedAt);
}
