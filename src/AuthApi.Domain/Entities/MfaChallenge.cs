using AuthApi.Domain.Enums;

namespace AuthApi.Domain.Entities;

public sealed class MfaChallenge
{
    private MfaChallenge() { }

    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public MfaChannelType ChannelType { get; private set; }
    public MfaPurpose Purpose { get; private set; }
    public string CodeHash { get; private set; } = default!;
    public DateTime ExpiresAt { get; private set; }
    public DateTime? ConsumedAt { get; private set; }
    public int Attempts { get; private set; }
    public DateTime CreatedAt { get; private set; }

    public static MfaChallenge Create(Guid id, Guid userId, MfaChannelType channel, MfaPurpose purpose, string codeHash, DateTime expiresAt, DateTime now) => new()
    {
        Id = id,
        UserId = userId,
        ChannelType = channel,
        Purpose = purpose,
        CodeHash = codeHash,
        ExpiresAt = expiresAt,
        CreatedAt = now
    };

    public bool IsUsable(DateTime now) => ConsumedAt is null && ExpiresAt > now;

    public void RegisterAttempt() => Attempts++;

    public void Consume(DateTime now) => ConsumedAt ??= now;
}
