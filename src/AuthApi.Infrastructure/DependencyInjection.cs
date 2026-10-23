using AuthApi.Application.Abstractions;
using AuthApi.Infrastructure.Fido2;
using AuthApi.Infrastructure.Notifications;
using AuthApi.Infrastructure.Persistence;
using AuthApi.Infrastructure.Persistence.Repositories;
using AuthApi.Infrastructure.Saml;
using AuthApi.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AuthApi.Infrastructure;

public static class DependencyInjection
{
    public const string MigrationsAssembly = "AuthApi.Infrastructure.Migrations";

    /// <param name="allowDevelopmentProviders">Permite los proveedores "Log" de email/SMS, que escriben OTPs en el log.</param>
    public static IServiceCollection AddInfrastructure(this IServiceCollection services, IConfiguration configuration, bool allowDevelopmentProviders)
    {
        services.AddMemoryCache();
        services.AddSingleton<ISecurityStampCache, MemorySecurityStampCache>();

        services.AddDbContext<AuthDbContext>(options => options.UseSqlServer(
            configuration.GetConnectionString("DefaultConnection"),
            sql => sql.MigrationsAssembly(MigrationsAssembly)));

        services.AddScoped<IUnitOfWork, UnitOfWork>();
        services.AddScoped<IUserRepository, UserRepository>();
        services.AddScoped<IMfaChannelRepository, MfaChannelRepository>();
        services.AddScoped<IMfaChallengeRepository, MfaChallengeRepository>();
        services.AddScoped<IPasskeyRepository, PasskeyRepository>();
        services.AddScoped<IFido2TransactionRepository, Fido2TransactionRepository>();
        services.AddScoped<IRecoveryCodeRepository, RecoveryCodeRepository>();
        services.AddScoped<IRefreshTokenRepository, RefreshTokenRepository>();
        services.AddScoped<IAuditLogRepository, AuditLogRepository>();
        services.AddScoped<IConsumedTokenStore, ConsumedTokenStore>();

        services.AddSingleton<IPasswordHasher, Argon2PasswordHasher>();
        services.AddSingleton<ITokenService, JwtTokenService>();
        services.AddSingleton<IFido2Service, Fido2Service>();
        services.AddSingleton<ISamlService, NotConfiguredSamlService>();
        services.AddSingleton<DatabaseInitializer>();

        AddEmail(services, configuration["Notifications:Email:Provider"], allowDevelopmentProviders);
        AddSms(services, configuration["Notifications:Sms:Provider"], allowDevelopmentProviders);
        return services;
    }

    private static void AddEmail(IServiceCollection services, string? provider, bool allowDev)
    {
        switch (provider)
        {
            case "Smtp" or "SmtpFake":
                services.AddSingleton<IEmailSender, SmtpEmailSender>();
                break;
            case "Log" when allowDev:
                services.AddSingleton<IEmailSender, LoggingEmailSender>();
                break;
            default:
                throw new InvalidOperationException($"Notifications:Email:Provider '{provider}' no es válido en este entorno.");
        }
    }

    private static void AddSms(IServiceCollection services, string? provider, bool allowDev)
    {
        switch (provider)
        {
            case "Twilio":
                services.AddHttpClient<ISmsSender, TwilioSmsSender>();
                break;
            case "Log" when allowDev:
                services.AddSingleton<ISmsSender, LoggingSmsSender>();
                break;
            default:
                throw new InvalidOperationException($"Notifications:Sms:Provider '{provider}' no es válido en este entorno.");
        }
    }
}
