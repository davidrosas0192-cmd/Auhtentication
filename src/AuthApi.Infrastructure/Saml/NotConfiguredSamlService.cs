using AuthApi.Application.Abstractions;
using AuthApi.Application.Common;

namespace AuthApi.Infrastructure.Saml;

/// <summary>
/// Contrato SAML2 preparado pero sin implementación: ComponentSpace es una librería comercial que requiere licencia.
/// Cuando <c>Sso:Enabled=true</c> y hasta que exista la implementación real, responde 501.
/// </summary>
public sealed class NotConfiguredSamlService : ISamlService
{
    private static AppException NotReady() =>
        AppException.NotImplemented("SAML2 está habilitado pero no existe una implementación de ComponentSpace registrada.");

    public Task<SamlResult> GetMetadataAsync(CancellationToken ct = default) => throw NotReady();

    public Task<SamlResult> StartLoginAsync(string? returnUrl, CancellationToken ct = default) => throw NotReady();

    public Task<SamlResult> ConsumeAssertionAsync(IReadOnlyDictionary<string, string> form, CancellationToken ct = default) => throw NotReady();

    public Task<SamlResult> LogoutAsync(IReadOnlyDictionary<string, string> form, CancellationToken ct = default) => throw NotReady();
}
