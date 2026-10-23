using AuthApi.Domain.Enums;

namespace AuthApi.Domain.Entities;

public sealed class RefreshToken
{
    private RefreshToken() { }

    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public string TokenHash { get; private set; } = default!;
    public Guid FamilyId { get; private set; }
    public DateTime CreatedAt { get; private set; }
    public DateTime ExpiresAt { get; private set; }
    public string? CreatedByIp { get; private set; }
    public DateTime? RevokedAt { get; private set; }
    public string? RevokedByIp { get; private set; }
    public string? ReplacedByTokenHash { get; private set; }
    public RevokedReason? RevokedReason { get; private set; }

    public bool IsRevoked => RevokedAt is not null;

    public bool IsExpired(DateTime now) => ExpiresAt <= now;

    public static RefreshToken Create(Guid userId, string tokenHash, Guid familyId, DateTime now, DateTime expiresAt, string? ip) => new()
    {
        Id = Guid.CreateVersion7(),
        UserId = userId,
        TokenHash = tokenHash,
        FamilyId = familyId,
        CreatedAt = now,
        ExpiresAt = expiresAt,
        CreatedByIp = ip
    };

    /// <summary>INV-6: una vez revocado no se vuelve a activar.</summary>
    public void Revoke(RevokedReason reason, DateTime now, string? ip, string? replacedByTokenHash = null)
    {
        if (IsRevoked) return;
        RevokedAt = now;
        RevokedByIp = ip;
        RevokedReason = reason;
        ReplacedByTokenHash = replacedByTokenHash;
    }
}
