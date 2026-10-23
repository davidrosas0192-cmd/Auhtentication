using AuthApi.Application.Auth;
using AuthApi.Application.Common;
using AuthApi.Application.Mfa;
using AuthApi.Application.Options;
using AuthApi.Application.Passkeys;
using AuthApi.Application.Security;
using AuthApi.Application.Users;
using FluentValidation;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace AuthApi.Application;

public static class DependencyInjection
{
    public static IServiceCollection AddApplication(this IServiceCollection services, IConfiguration configuration)
    {
        AddOptions<JwtOptions>(services, configuration, JwtOptions.SectionName);
        AddOptions<PasswordPolicyOptions>(services, configuration, PasswordPolicyOptions.SectionName);
        AddOptions<Argon2Options>(services, configuration, Argon2Options.SectionName);
        AddOptions<MfaOptions>(services, configuration, MfaOptions.SectionName);
        AddOptions<LockoutOptions>(services, configuration, LockoutOptions.SectionName);
        AddOptions<NotificationsOptions>(services, configuration, NotificationsOptions.SectionName);
        AddOptions<PasswordResetOptions>(services, configuration, PasswordResetOptions.SectionName);
        AddOptions<SsoOptions>(services, configuration, SsoOptions.SectionName);
        AddOptions<PasskeysOptions>(services, configuration, PasskeysOptions.SectionName);
        AddOptions<InitialAdminOptions>(services, configuration, InitialAdminOptions.SectionName);

        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<IRoleCatalog>(_ => RoleCatalog.CreateDefault());
        services.AddSingleton<PasswordPolicy>();

        services.AddScoped<IAuditService, AuditService>();
        services.AddScoped<IPurposeTokenService, PurposeTokenService>();
        services.AddScoped<ITokenValidationGuard, TokenValidationGuard>();
        services.AddScoped<ISessionService, SessionService>();
        services.AddScoped<IAuthService, AuthService>();
        services.AddScoped<IOtpService, OtpService>();
        services.AddScoped<IMfaLoginService, MfaLoginService>();
        services.AddScoped<IMfaEnrollmentService, MfaEnrollmentService>();
        services.AddScoped<IRecoveryCodeService, RecoveryCodeService>();
        services.AddScoped<IPasskeyService, PasskeyService>();
        services.AddScoped<IUserService, UserService>();

        services.AddValidatorsFromAssemblyContaining<AuthService>(ServiceLifetime.Singleton);
        return services;
    }

    // Fallar al arrancar ante configuración inválida es preferible a fallar en la primera petición.
    private static void AddOptions<T>(IServiceCollection services, IConfiguration configuration, string section) where T : class =>
        services.AddOptions<T>().Bind(configuration.GetSection(section)).ValidateDataAnnotations().ValidateOnStart();
}
