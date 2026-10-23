using AuthApi.Application.Abstractions;
using AuthApi.Application.Options;
using AuthApi.Application.Security;
using AuthApi.Infrastructure.Security;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;

namespace AuthApi.Api.Infrastructure;

public static class Policies
{
    public const string Access = "Access";
    public const string PasswordChange = "PasswordChange";
    public const string MfaLogin = "MfaLogin";
    public const string MfaEnrollment = "MfaEnrollment";
    public const string AccessOrMfaReset = "AccessOrMfaReset";
    public const string AccessOrEnrollment = "AccessOrEnrollment";
    public const string CanManageUsers = "CanManageUsers";
    public const string CanAssignRoles = "CanAssignRoles";
    public const string IsAdmin = "IsAdmin";
}

/// <summary>Exige que el claim <c>purpose</c> del JWT sea uno de los permitidos por el endpoint.</summary>
public sealed class PurposeRequirement(params string[] purposes) : IAuthorizationRequirement
{
    public IReadOnlyCollection<string> Purposes { get; } = purposes;
}

public sealed class PurposeAuthorizationHandler : AuthorizationHandler<PurposeRequirement>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, PurposeRequirement requirement)
    {
        var purpose = context.User.FindFirst(JwtClaims.Purpose)?.Value;
        if (purpose is not null && requirement.Purposes.Contains(purpose))
            context.Succeed(requirement);
        return Task.CompletedTask;
    }
}

internal sealed class ConfigureAuthorization(IRoleCatalog roles) : IConfigureOptions<AuthorizationOptions>
{
    public void Configure(AuthorizationOptions options)
    {
        AuthorizationPolicy ForPurposes(params string[] purposes) =>
            new AuthorizationPolicyBuilder().RequireAuthenticatedUser().AddRequirements(new PurposeRequirement(purposes)).Build();

        AuthorizationPolicy ForCapability(RoleCapability capability) =>
            new AuthorizationPolicyBuilder().RequireAuthenticatedUser()
                .AddRequirements(new PurposeRequirement(TokenPurposes.Access))
                .RequireRole(roles.RolesWith(capability)).Build();

        // Seguro por defecto: cualquier endpoint sin policy explícita exige un access token (no tokens de propósito).
        options.DefaultPolicy = ForPurposes(TokenPurposes.Access);
        options.FallbackPolicy = options.DefaultPolicy;

        options.AddPolicy(Policies.Access, options.DefaultPolicy);
        options.AddPolicy(Policies.PasswordChange, ForPurposes(TokenPurposes.PasswordChange));
        options.AddPolicy(Policies.MfaLogin, ForPurposes(TokenPurposes.MfaLogin));
        options.AddPolicy(Policies.MfaEnrollment, ForPurposes(TokenPurposes.MfaEnrollment));
        options.AddPolicy(Policies.AccessOrMfaReset, ForPurposes(TokenPurposes.Access, TokenPurposes.MfaReset));
        options.AddPolicy(Policies.AccessOrEnrollment, ForPurposes(TokenPurposes.Access, TokenPurposes.MfaEnrollment));
        options.AddPolicy(Policies.CanManageUsers, ForCapability(RoleCapability.ManageUsers));
        options.AddPolicy(Policies.CanAssignRoles, ForCapability(RoleCapability.AssignRoles));
        options.AddPolicy(Policies.IsAdmin, ForCapability(RoleCapability.Admin));
    }
}

internal sealed class ConfigureJwtBearer(IOptions<JwtOptions> jwt, TimeProvider clock) : IConfigureNamedOptions<JwtBearerOptions>
{
    public void Configure(JwtBearerOptions options) => Configure(JwtBearerDefaults.AuthenticationScheme, options);

    public void Configure(string? name, JwtBearerOptions options)
    {
        if (name != JwtBearerDefaults.AuthenticationScheme) return;

        options.MapInboundClaims = false;
        options.TokenValidationParameters = JwtValidation.CreateParameters(jwt.Value, clock);
        options.Events = new JwtBearerEvents
        {
            OnTokenValidated = async context =>
            {
                var principal = context.Principal!;
                var jsonToken = context.SecurityToken as JsonWebToken;
                var purpose = principal.FindFirst(JwtClaims.Purpose)?.Value;
                var jti = jsonToken?.Id;

                if (!Guid.TryParse(principal.FindFirst(JwtClaims.Subject)?.Value, out var userId)
                    || !Guid.TryParse(principal.FindFirst(JwtClaims.SecurityStamp)?.Value, out var stamp)
                    || purpose is null || jti is null)
                {
                    context.Fail("Token malformado.");
                    return;
                }

                var guard = context.HttpContext.RequestServices.GetRequiredService<ITokenValidationGuard>();
                if (!await guard.IsValidAsync(userId, stamp, purpose, jti, context.HttpContext.RequestAborted))
                    context.Fail("Token revocado, consumido o de un usuario inactivo.");
            }
        };
    }
}
