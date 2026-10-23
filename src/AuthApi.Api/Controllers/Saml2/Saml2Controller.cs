using AuthApi.Api.Infrastructure;
using AuthApi.Application.Abstractions;
using AuthApi.Application.Common;
using AuthApi.Application.Options;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.Options;

namespace AuthApi.Api.Controllers;

/// <summary>Responde 503 mientras <c>Sso:Enabled</c> sea false (spec §5).</summary>
public sealed class SsoEnabledFilter(IOptions<SsoOptions> options) : IAsyncActionFilter
{
    public Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        if (options.Value.Enabled) return next();

        var problem = ProblemDetailsExceptionHandler.Build(ErrorKind.ServiceUnavailable, "SSO (SAML2) está deshabilitado.", null);
        context.Result = new ObjectResult(problem) { StatusCode = StatusCodes.Status503ServiceUnavailable, ContentTypes = { "application/problem+json" } };
        return Task.CompletedTask;
    }
}

/// <summary>Contrato SAML2 (ComponentSpace) preparado; inactivo por flag.</summary>
[Route("api/saml2")]
[AllowAnonymous]
[ServiceFilter(typeof(SsoEnabledFilter))]
public sealed class Saml2Controller(ISamlService saml) : ApiControllerBase
{
    [HttpGet("metadata")]
    public async Task<IActionResult> Metadata(CancellationToken ct) => ToResult(await saml.GetMetadataAsync(ct));

    [HttpGet("login")]
    public async Task<IActionResult> Login([FromQuery] string? returnUrl, CancellationToken ct) =>
        ToResult(await saml.StartLoginAsync(returnUrl, ct));

    [HttpPost("acs")]
    public async Task<IActionResult> AssertionConsumerService(CancellationToken ct) =>
        ToResult(await saml.ConsumeAssertionAsync(await ReadFormAsync(ct), ct));

    [HttpPost("logout")]
    public async Task<IActionResult> Logout(CancellationToken ct) =>
        ToResult(await saml.LogoutAsync(await ReadFormAsync(ct), ct));

    private async Task<IReadOnlyDictionary<string, string>> ReadFormAsync(CancellationToken ct) =>
        Request.HasFormContentType
            ? (await Request.ReadFormAsync(ct)).ToDictionary(kv => kv.Key, kv => kv.Value.ToString())
            : new Dictionary<string, string>();

    private IActionResult ToResult(SamlResult result) =>
        result.RedirectUrl is not null
            ? Redirect(result.RedirectUrl)
            : Content(result.Content ?? string.Empty, result.ContentType ?? "text/plain");
}
