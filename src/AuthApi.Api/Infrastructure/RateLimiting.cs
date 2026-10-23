using System.ComponentModel.DataAnnotations;
using System.Net;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace AuthApi.Api.Infrastructure;

public sealed class RateLimitRule
{
    [Range(1, 100_000)] public int PermitLimit { get; set; } = 10;
    [Range(1, 86_400)] public int WindowSeconds { get; set; } = 60;
}

public sealed class RateLimitingOptions
{
    public const string SectionName = "RateLimiting";

    public RateLimitRule Login { get; set; } = new() { PermitLimit = 10, WindowSeconds = 60 };
    public RateLimitRule MfaSend { get; set; } = new() { PermitLimit = 5, WindowSeconds = 60 };
    public RateLimitRule ForgotPassword { get; set; } = new() { PermitLimit = 5, WindowSeconds = 60 };
}

public static class RateLimitPolicies
{
    public const string Login = "login";
    public const string MfaSend = "mfa-send";
    public const string ForgotPassword = "forgot-password";
}

public static class RateLimitingSetup
{
    public static IServiceCollection AddAuthRateLimiting(this IServiceCollection services, IConfiguration configuration)
    {
        var options = configuration.GetSection(RateLimitingOptions.SectionName).Get<RateLimitingOptions>() ?? new RateLimitingOptions();

        services.AddRateLimiter(limiter =>
        {
            limiter.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            limiter.OnRejected = async (context, ct) =>
            {
                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                    context.HttpContext.Response.Headers.RetryAfter = ((int)retryAfter.TotalSeconds).ToString();

                context.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                await context.HttpContext.Response.WriteAsJsonAsync(new ProblemDetails
                {
                    Status = StatusCodes.Status429TooManyRequests,
                    Title = "Demasiadas solicitudes.",
                    Detail = "Se superó el límite de solicitudes. Intente nuevamente más tarde."
                }, (System.Text.Json.JsonSerializerOptions?)null, "application/problem+json", ct);
            };

            AddPolicy(limiter, RateLimitPolicies.Login, options.Login);
            AddPolicy(limiter, RateLimitPolicies.MfaSend, options.MfaSend);
            AddPolicy(limiter, RateLimitPolicies.ForgotPassword, options.ForgotPassword);
        });
        return services;
    }

    private static void AddPolicy(RateLimiterOptions limiter, string name, RateLimitRule rule) =>
        limiter.AddPolicy(name, context => RateLimitPartition.GetFixedWindowLimiter(
            $"{name}:{context.Connection.RemoteIpAddress ?? IPAddress.None}",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = rule.PermitLimit,
                Window = TimeSpan.FromSeconds(rule.WindowSeconds),
                QueueLimit = 0
            }));
}
