using AuthApi.Domain.Exceptions;

namespace AuthApi.Domain.Entities;

public sealed class RecoveryCode
{
    private RecoveryCode() { }

    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public string CodeHash { get; private set; } = default!;
    public DateTime? UsedAt { get; private set; }
    public DateTime CreatedAt { get; private set; }

    public static RecoveryCode Create(Guid userId, string codeHash, DateTime now) => new()
    {
        Id = Guid.CreateVersion7(),
        UserId = userId,
        CodeHash = codeHash,
        CreatedAt = now
    };

    /// <summary>INV-4: <c>UsedAt</c> es inmutable una vez asignado.</summary>
    public void MarkUsed(DateTime now)
    {
        if (UsedAt is not null)
            throw new BusinessRuleException("El recovery code ya fue utilizado.");
        UsedAt = now;
    }
}
