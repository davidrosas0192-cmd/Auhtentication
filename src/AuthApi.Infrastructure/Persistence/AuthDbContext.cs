using AuthApi.Application.Abstractions;
using AuthApi.Domain.Entities;
using Microsoft.EntityFrameworkCore;

namespace AuthApi.Infrastructure.Persistence;

public sealed class AuthDbContext(DbContextOptions<AuthDbContext> options, ISecurityStampCache? stampCache = null) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<UserMfaChannel> MfaChannels => Set<UserMfaChannel>();
    public DbSet<MfaChallenge> MfaChallenges => Set<MfaChallenge>();
    public DbSet<UserPasskey> Passkeys => Set<UserPasskey>();
    public DbSet<Fido2Transaction> Fido2Transactions => Set<Fido2Transaction>();
    public DbSet<RecoveryCode> RecoveryCodes => Set<RecoveryCode>();
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();
    public DbSet<ConsumedToken> ConsumedTokens => Set<ConsumedToken>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(AuthDbContext).Assembly);

        // Username/Email son case-insensitive (spec §3.1).
        var collation = Database.ProviderName == "Microsoft.EntityFrameworkCore.Sqlite" ? "NOCASE" : "Latin1_General_CI_AS";
        modelBuilder.Entity<User>().Property(u => u.Username).UseCollation(collation);
        modelBuilder.Entity<User>().Property(u => u.Email).UseCollation(collation);
    }

    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
    {
        // Todas las fechas se manejan en UTC (spec §11); EF las devuelve con Kind=Unspecified.
        configurationBuilder.Properties<DateTime>().HaveConversion<UtcDateTimeConverter>();
        configurationBuilder.Properties<DateTime?>().HaveConversion<NullableUtcDateTimeConverter>();
    }

    public override async Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        var modifiedUsers = ChangeTracker.Entries<User>()
            .Where(e => e.State == EntityState.Modified)
            .Select(e => e.Entity.Id)
            .ToArray();

        var result = await base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);

        // Invalida el caché de SecurityStamp tras persistir para que la revocación sea inmediata en este nodo.
        foreach (var id in modifiedUsers)
            stampCache?.Invalidate(id);
        return result;
    }
}
