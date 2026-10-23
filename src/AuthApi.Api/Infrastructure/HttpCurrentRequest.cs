using System.Security.Claims;
using AuthApi.Application.Abstractions;
using AuthApi.Infrastructure.Security;

namespace AuthApi.Api.Infrastructure;

internal sealed class HttpCurrentRequest(IHttpContextAccessor accessor) : ICurrentRequest
{
    private const int MaxIpLength = 45;

    private HttpContext? Context => accessor.HttpContext;
    private ClaimsPrincipal? Principal => Context?.User;

    public Guid? UserId => Guid.TryParse(Principal?.FindFirst(JwtClaims.Subject)?.Value, out var id) ? id : null;

    public string? Role => Principal?.FindFirst(JwtClaims.Role)?.Value;

    public string? TokenId => Principal?.FindFirst(JwtClaims.TokenId)?.Value;

    public string? TokenPurpose => Principal?.FindFirst(JwtClaims.Purpose)?.Value;

    public DateTime? TokenExpiresAt =>
        long.TryParse(Principal?.FindFirst("exp")?.Value, out var exp) ? DateTimeOffset.FromUnixTimeSeconds(exp).UtcDateTime : null;

    public string? IpAddress
    {
        get
        {
            var ip = Context?.Connection.RemoteIpAddress?.ToString();
            return ip is { Length: > MaxIpLength } ? ip[..MaxIpLength] : ip;
        }
    }

    public string? UserAgent => Context?.Request.Headers.UserAgent.ToString() is { Length: > 0 } ua ? ua : null;
}
