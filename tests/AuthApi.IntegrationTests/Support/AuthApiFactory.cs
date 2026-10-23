using AuthApi.Application.Abstractions;
using AuthApi.Domain.Constants;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;
using AuthApi.Infrastructure.Persistence;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;

namespace AuthApi.IntegrationTests.Support;

public sealed class AuthApiFactory : WebApplicationFactory<Program>
{
    public const string StrongPassword = "Str0ng!Passw0rd#1";

    private readonly SqliteConnection _connection = new("DataSource=:memory:");

    public FakeTimeProvider Clock { get; } = new(DateTimeOffset.UtcNow);
    public CapturingNotifier Notifier { get; } = new();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        _connection.Open();
        builder.UseEnvironment("Testing");

        var settings = new Dictionary<string, string>
        {
            ["Jwt:SigningKey"] = "integration-tests-only-signing-key-0123456789",
            ["Database:ApplyMigrationsOnStartup"] = "true",
            ["Notifications:Email:Provider"] = "Log",
            ["Notifications:Sms:Provider"] = "Log",
            ["Argon2:MemorySizeKb"] = "64",
            ["Argon2:Iterations"] = "1",
            ["Mfa:ResendCooldownSeconds"] = "0",
            ["RateLimiting:Login:PermitLimit"] = "100000",
            ["RateLimiting:MfaSend:PermitLimit"] = "100000",
            ["RateLimiting:ForgotPassword:PermitLimit"] = "100000"
        };
        foreach (var (key, value) in settings)
            builder.UseSetting(key, value);

        builder.ConfigureServices(services =>
        {
            services.RemoveAll<DbContextOptions<AuthDbContext>>();
            services.RemoveAll<IDbContextOptionsConfiguration<AuthDbContext>>();
            services.AddDbContext<AuthDbContext>(options => options.UseSqlite(_connection));

            services.RemoveAll<TimeProvider>();
            services.AddSingleton<TimeProvider>(Clock);

            services.RemoveAll<IEmailSender>();
            services.RemoveAll<ISmsSender>();
            services.AddSingleton<IEmailSender>(Notifier);
            services.AddSingleton<ISmsSender>(Notifier);
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing) _connection.Dispose();
    }

    /// <summary>Cliente sin manejo automático de cookies: los tests controlan la cookie <c>rt</c> a mano.</summary>
    public new HttpClient CreateClient() => base.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        HandleCookies = false,
        AllowAutoRedirect = false
    });

    public async Task<T> WithDbAsync<T>(Func<AuthDbContext, Task<T>> action)
    {
        using var scope = Services.CreateScope();
        return await action(scope.ServiceProvider.GetRequiredService<AuthDbContext>());
    }

    public async Task WithDbAsync(Func<AuthDbContext, Task> action) =>
        await WithDbAsync(async db => { await action(db); return 0; });

    public async Task<Guid> SeedUserAsync(
        string username,
        string role = Roles.User,
        bool temporaryPassword = false,
        string password = StrongPassword,
        bool active = true)
    {
        using var scope = Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();

        var user = User.Create(username, $"{username}@example.com", hasher.Hash(password), role,
            new UserProfile("Test", username, null, null, null, null, null, null), temporaryPassword, Clock.GetUtcNow().UtcDateTime);
        if (!active) user.Deactivate(Clock.GetUtcNow().UtcDateTime);
        db.Users.Add(user);
        await db.SaveChangesAsync();
        return user.Id;
    }

    /// <summary>Deja al usuario con MFA habilitado y los canales indicados ya verificados (LastUsedAt opcional).</summary>
    public async Task SeedMfaAsync(Guid userId, params (MfaChannelType Type, string Destination, DateTime? LastUsedAt)[] channels)
    {
        await WithDbAsync(async db =>
        {
            var now = Clock.GetUtcNow().UtcDateTime;
            foreach (var (type, destination, lastUsed) in channels)
            {
                var channel = UserMfaChannel.CreatePending(userId, type, destination, now);
                channel.MarkVerified(now);
                if (lastUsed is not null) channel.RegisterUse(lastUsed.Value);
                db.MfaChannels.Add(channel);
            }

            var user = await db.Users.SingleAsync(u => u.Id == userId);
            user.EnableMfa(channels.Length, now);
            await db.SaveChangesAsync();
        });
    }
}
