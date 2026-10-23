using AuthApi.Application.Auth;
using AuthApi.Application.Options;
using Microsoft.Extensions.Options;

namespace AuthApi.Api.Infrastructure;

/// <summary>Escritura/borrado de la cookie HttpOnly del refresh token (spec §9.2).</summary>
public sealed class RefreshCookieWriter(IOptions<JwtOptions> options)
{
    private readonly JwtOptions _jwt = options.Value;

    public string CookieName => _jwt.RefreshTokenCookieName;

    public void Write(HttpResponse response, IssuedRefreshToken token) =>
        response.Cookies.Append(_jwt.RefreshTokenCookieName, token.Token, BuildOptions(token.ExpiresAt));

    public void Delete(HttpResponse response) =>
        response.Cookies.Delete(_jwt.RefreshTokenCookieName, BuildOptions(null));

    private CookieOptions BuildOptions(DateTime? expiresAt) => new()
    {
        HttpOnly = true,
        Secure = _jwt.RefreshTokenCookieSecure,
        SameSite = Enum.Parse<SameSiteMode>(_jwt.RefreshTokenCookieSameSite, ignoreCase: true),
        Path = _jwt.RefreshTokenCookiePath,
        Expires = expiresAt is null ? null : new DateTimeOffset(expiresAt.Value, TimeSpan.Zero),
        IsEssential = true
    };
}
