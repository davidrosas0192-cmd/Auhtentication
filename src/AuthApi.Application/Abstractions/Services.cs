using System.Text.Json;
using AuthApi.Domain.Entities;

namespace AuthApi.Application.Abstractions;

public interface IPasswordHasher
{
    string Hash(string password);

    /// <summary>Con <paramref name="hash"/> nulo ejecuta un hash ficticio para igualar tiempos (anti user-enumeration).</summary>
    bool Verify(string password, string? hash);
}

public static class TokenPurposes
{
    public const string Access = "access";
    public const string MfaLogin = "mfa_login";
    public const string PasswordChange = "password_change";
    public const string MfaEnrollment = "mfa_enrollment";
    public const string PasswordReset = "password_reset";
    public const string MfaReset = "mfa_reset";
}

public sealed record IssuedToken(string Token, string Jti, DateTime ExpiresAt);

public sealed record PurposeTokenClaims(Guid UserId, string Jti, Guid SecurityStamp, DateTime ExpiresAt);

public interface ITokenService
{
    IssuedToken IssueAccessToken(User user);
    IssuedToken IssuePurposeToken(User user, string purpose);

    /// <summary>Valida firma, vigencia y propósito de un token recibido fuera del header Authorization.</summary>
    Task<PurposeTokenClaims?> ValidateAsync(string token, string expectedPurpose);
}

/// <summary>Datos de la petición/identidad actual, abstraídos de HTTP.</summary>
public interface ICurrentRequest
{
    Guid? UserId { get; }
    string? Role { get; }
    string? TokenId { get; }
    string? TokenPurpose { get; }
    DateTime? TokenExpiresAt { get; }
    string? IpAddress { get; }
    string? UserAgent { get; }
}

public interface IEmailSender
{
    Task SendAsync(string to, string subject, string body, CancellationToken ct = default);
}

public interface ISmsSender
{
    Task SendAsync(string to, string message, CancellationToken ct = default);
}

/// <summary>Caché del SecurityStamp (spec §9.1) para validar access tokens sin ir a BD en cada request.</summary>
public interface ISecurityStampCache
{
    bool TryGet(Guid userId, out SecurityStampEntry entry);
    void Set(Guid userId, SecurityStampEntry entry);
    void Invalidate(Guid userId);
}

public sealed record SecurityStampEntry(Guid Stamp, bool IsActive);

public sealed record Fido2Options(string Challenge, JsonElement Json);

public sealed record Fido2Credential(string CredentialId, string PublicKey, uint SignCount);

public sealed class Fido2VerificationException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>Fachada sobre FIDO2NetLib: Application no conoce la librería.</summary>
public interface IFido2Service
{
    Fido2Options CreateRegistrationOptions(Guid userId, string username, string displayName, IReadOnlyCollection<string> excludeCredentialIds);

    Task<Fido2Credential> CompleteRegistrationAsync(
        string optionsJson,
        JsonElement attestationResponse,
        Func<string, Task<bool>> isCredentialIdUnique,
        CancellationToken ct = default);

    Fido2Options CreateAssertionOptions(IReadOnlyCollection<string> allowedCredentialIds);

    string GetAssertionCredentialId(JsonElement assertionResponse);

    /// <summary>Devuelve el nuevo signCount.</summary>
    Task<uint> CompleteAssertionAsync(
        string optionsJson,
        JsonElement assertionResponse,
        string publicKey,
        uint storedSignCount,
        CancellationToken ct = default);
}

public sealed record SamlResult(string? Content, string? ContentType, string? RedirectUrl);

/// <summary>Contrato SAML2 (ComponentSpace) preparado; la implementación real requiere licencia comercial.</summary>
public interface ISamlService
{
    Task<SamlResult> GetMetadataAsync(CancellationToken ct = default);
    Task<SamlResult> StartLoginAsync(string? returnUrl, CancellationToken ct = default);
    Task<SamlResult> ConsumeAssertionAsync(IReadOnlyDictionary<string, string> form, CancellationToken ct = default);
    Task<SamlResult> LogoutAsync(IReadOnlyDictionary<string, string> form, CancellationToken ct = default);
}
