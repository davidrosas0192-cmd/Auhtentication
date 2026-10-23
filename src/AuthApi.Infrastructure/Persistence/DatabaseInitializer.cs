using AuthApi.Application.Abstractions;
using AuthApi.Application.Options;
using AuthApi.Domain.Constants;
using AuthApi.Domain.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthApi.Infrastructure.Persistence;

public sealed class DatabaseInitializer(
    IServiceScopeFactory scopes,
    ILogger<DatabaseInitializer> logger)
{
    /// <summary>Aplica migraciones (si se pide) y siembra el Administrator inicial cuando no hay usuarios.</summary>
    public async Task InitializeAsync(bool applyMigrations, bool allowDefaultAdminPassword, CancellationToken ct = default)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();

        if (applyMigrations)
        {
            if (db.Database.IsSqlServer())
                await db.Database.MigrateAsync(ct);
            else
                await db.Database.EnsureCreatedAsync(ct);
        }

        await SeedInitialAdminAsync(db, scope.ServiceProvider, allowDefaultAdminPassword, ct);
    }

    private async Task SeedInitialAdminAsync(AuthDbContext db, IServiceProvider services, bool allowDefaultPassword, CancellationToken ct)
    {
        if (await db.Users.AnyAsync(ct)) return;

        var options = services.GetRequiredService<IOptions<InitialAdminOptions>>().Value;
        if (!allowDefaultPassword && options.Password == InitialAdminOptions.DefaultPassword)
            throw new InvalidOperationException("Configure InitialAdmin:Password con un valor distinto al por defecto antes de sembrar el Administrator inicial.");

        var hasher = services.GetRequiredService<IPasswordHasher>();
        var clock = services.GetRequiredService<TimeProvider>();

        var admin = User.Create(
            options.Username,
            options.Email,
            hasher.Hash(options.Password),
            Roles.Administrator,
            new UserProfile("Initial", "Administrator", null, null, null, null, null, null),
            temporaryPassword: true,
            clock.GetUtcNow().UtcDateTime);

        db.Users.Add(admin);
        await db.SaveChangesAsync(ct);
        logger.LogWarning("Se creó el Administrator inicial '{Username}' con password temporal: debe cambiarse en el primer login.", admin.Username);
    }
}
