using System.Buffers.Text;
using System.Text.Json;
using AuthApi.Application.Abstractions;
using AuthApi.Application.Options;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.Extensions.Options;
using AppFido2Exception = AuthApi.Application.Abstractions.Fido2VerificationException;
using LibFido2Exception = Fido2NetLib.Fido2VerificationException;

namespace AuthApi.Infrastructure.Fido2;

public sealed class Fido2Service : IFido2Service
{
    private readonly Fido2NetLib.Fido2 _fido2;

    public Fido2Service(IOptions<PasskeysOptions> options)
    {
        var o = options.Value;
        _fido2 = new Fido2NetLib.Fido2(new Fido2Configuration
        {
            RPID = o.RelyingPartyId,
            RPName = o.RelyingPartyName,
            Origins = new HashSet<string>(o.Origins)
        }, metadataService: null!);
    }

    public Fido2Options CreateRegistrationOptions(Guid userId, string username, string displayName, IReadOnlyCollection<string> excludeCredentialIds)
    {
        var options = _fido2.RequestNewCredential(new RequestNewCredentialParams
        {
            User = new Fido2User { Id = userId.ToByteArray(), Name = username, DisplayName = displayName },
            ExcludeCredentials = excludeCredentialIds.Select(ToDescriptor).ToList(),
            AttestationPreference = AttestationConveyancePreference.None
        });
        return new Fido2Options(Base64Url.EncodeToString(options.Challenge), ToElement(options.ToJson()));
    }

    public async Task<Fido2Credential> CompleteRegistrationAsync(
        string optionsJson,
        JsonElement attestationResponse,
        Func<string, Task<bool>> isCredentialIdUnique,
        CancellationToken ct = default)
    {
        try
        {
            var original = CredentialCreateOptions.FromJson(optionsJson);
            var response = Deserialize<AuthenticatorAttestationRawResponse>(attestationResponse);
            var credential = await _fido2.MakeNewCredentialAsync(new MakeNewCredentialParams
            {
                AttestationResponse = response,
                OriginalOptions = original,
                IsCredentialIdUniqueToUserCallback = async (args, _) => await isCredentialIdUnique(Base64Url.EncodeToString(args.CredentialId))
            }, ct);

            return new Fido2Credential(Base64Url.EncodeToString(credential.Id), Convert.ToBase64String(credential.PublicKey), credential.SignCount);
        }
        catch (Exception ex) when (ex is LibFido2Exception or JsonException or FormatException)
        {
            throw new AppFido2Exception("La atestación FIDO2 no es válida.", ex);
        }
    }

    public Fido2Options CreateAssertionOptions(IReadOnlyCollection<string> allowedCredentialIds)
    {
        var options = _fido2.GetAssertionOptions(new GetAssertionOptionsParams
        {
            AllowedCredentials = allowedCredentialIds.Select(ToDescriptor).ToList(),
            UserVerification = UserVerificationRequirement.Preferred
        });
        return new Fido2Options(Base64Url.EncodeToString(options.Challenge), ToElement(options.ToJson()));
    }

    public string GetAssertionCredentialId(JsonElement assertionResponse)
    {
        try
        {
            return Base64Url.EncodeToString(Deserialize<AuthenticatorAssertionRawResponse>(assertionResponse).RawId);
        }
        catch (Exception ex) when (ex is JsonException or FormatException or ArgumentNullException)
        {
            throw new AppFido2Exception("La aserción FIDO2 no es válida.", ex);
        }
    }

    public async Task<uint> CompleteAssertionAsync(
        string optionsJson,
        JsonElement assertionResponse,
        string publicKey,
        uint storedSignCount,
        CancellationToken ct = default)
    {
        try
        {
            var result = await _fido2.MakeAssertionAsync(new MakeAssertionParams
            {
                AssertionResponse = Deserialize<AuthenticatorAssertionRawResponse>(assertionResponse),
                OriginalOptions = AssertionOptions.FromJson(optionsJson),
                StoredPublicKey = Convert.FromBase64String(publicKey),
                StoredSignatureCounter = storedSignCount,
                // Las credenciales permitidas ya se restringieron al usuario autenticado por password (INV-7).
                IsUserHandleOwnerOfCredentialIdCallback = (_, _) => Task.FromResult(true)
            }, ct);
            return result.SignCount;
        }
        catch (Exception ex) when (ex is LibFido2Exception or JsonException or FormatException)
        {
            throw new AppFido2Exception("La aserción FIDO2 no es válida.", ex);
        }
    }

    private static PublicKeyCredentialDescriptor ToDescriptor(string credentialId) =>
        new(Base64Url.DecodeFromChars(credentialId));

    private static JsonElement ToElement(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.Clone();
    }

    private static T Deserialize<T>(JsonElement element) =>
        JsonSerializer.Deserialize<T>(element.GetRawText()) ?? throw new JsonException("Cuerpo FIDO2 vacío.");
}
