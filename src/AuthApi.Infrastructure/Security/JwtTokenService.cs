using AuthApi.Application.Abstractions;
using AuthApi.Application.Options;
using AuthApi.Domain.Entities;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthApi.Infrastructure.Security;

public static class JwtValidation
{
    public static SymmetricSecurityKey CreateKey(JwtOptions options) => new(System.Text.Encoding.UTF8.GetBytes(options.SigningKey));

    public static TokenValidationParameters CreateParameters(JwtOptions options, TimeProvider clock)
    {
        var skew = TimeSpan.FromSeconds(options.ClockSkewSeconds);
        return new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = options.Issuer,
            ValidateAudience = true,
            ValidAudience = options.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = CreateKey(options),
            ValidAlgorithms = [options.Algorithm],
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = skew,
            NameClaimType = JwtClaims.Subject,
            RoleClaimType = JwtClaims.Role,
            // La vigencia se evalúa con el TimeProvider de la app (determinista en tests).
            LifetimeValidator = (notBefore, expires, _, _) =>
            {
                var now = clock.GetUtcNow().UtcDateTime;
                return expires is not null && expires.Value.Add(skew) > now && (notBefore is null || notBefore.Value.Subtract(skew) <= now);
            }
        };
    }
}

public static class JwtClaims
{
    public const string Subject = "sub";
    public const string Role = "role";
    public const string TokenId = "jti";
    public const string SecurityStamp = "sst";
    public const string Purpose = "purpose";
}

public sealed class JwtTokenService(IOptions<JwtOptions> options, TimeProvider clock) : ITokenService
{
    private readonly JwtOptions _options = options.Value;
    private readonly JsonWebTokenHandler _handler = new();

    public IssuedToken IssueAccessToken(User user) =>
        Issue(user, TokenPurposes.Access, TimeSpan.FromMinutes(_options.AccessTokenExpirationMinutes));

    public IssuedToken IssuePurposeToken(User user, string purpose) =>
        Issue(user, purpose, TimeSpan.FromMinutes(_options.PurposeTokenExpirationMinutes));

    public async Task<PurposeTokenClaims?> ValidateAsync(string token, string expectedPurpose)
    {
        var result = await _handler.ValidateTokenAsync(token, JwtValidation.CreateParameters(_options, clock));
        if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt) return null;

        if (!jwt.TryGetPayloadValue<string>(JwtClaims.Purpose, out var purpose) || purpose != expectedPurpose) return null;
        if (!jwt.TryGetPayloadValue<string>(JwtClaims.SecurityStamp, out var stamp) || !Guid.TryParse(stamp, out var stampId)) return null;
        if (!Guid.TryParse(jwt.Subject, out var userId) || string.IsNullOrEmpty(jwt.Id)) return null;

        return new PurposeTokenClaims(userId, jwt.Id, stampId, jwt.ValidTo);
    }

    private IssuedToken Issue(User user, string purpose, TimeSpan lifetime)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        var expires = now.Add(lifetime);
        var jti = Guid.NewGuid().ToString("N");

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = _options.Issuer,
            Audience = _options.Audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = expires,
            SigningCredentials = new SigningCredentials(JwtValidation.CreateKey(_options), _options.Algorithm),
            Claims = new Dictionary<string, object>
            {
                [JwtClaims.Subject] = user.Id.ToString(),
                [JwtClaims.Role] = user.Role,
                [JwtClaims.TokenId] = jti,
                [JwtClaims.SecurityStamp] = user.SecurityStamp.ToString(),
                [JwtClaims.Purpose] = purpose
            }
        };

        return new IssuedToken(_handler.CreateToken(descriptor), jti, expires);
    }
}
