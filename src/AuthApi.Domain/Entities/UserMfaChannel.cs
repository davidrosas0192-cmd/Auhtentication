using AuthApi.Domain.Enums;

namespace AuthApi.Domain.Entities;

public sealed class UserMfaChannel
{
    private UserMfaChannel() { }

    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public MfaChannelType ChannelType { get; private set; }
    public string Destination { get; private set; } = default!;
    public bool IsActive { get; private set; }
    public DateTime? VerifiedAt { get; private set; }
    public DateTime? LastUsedAt { get; private set; }
    public int FailedAttempts { get; private set; }
    public DateTime? LockedUntil { get; private set; }
    public DateTime CreatedAt { get; private set; }

    /// <summary>Factor realmente verificado y vigente (base de INV-3).</summary>
    public bool IsVerifiedAndActive => IsActive && VerifiedAt is not null;

    public static UserMfaChannel CreatePending(Guid userId, MfaChannelType type, string destination, DateTime now) => new()
    {
        Id = Guid.CreateVersion7(),
        UserId = userId,
        ChannelType = type,
        Destination = destination,
        CreatedAt = now
    };

    /// <summary>Reinicia un canal inactivo (p.ej. tras uso de recovery code) para volver a verificarlo.</summary>
    public void Restart(string destination)
    {
        Destination = destination;
        IsActive = false;
        VerifiedAt = null;
        FailedAttempts = 0;
        LockedUntil = null;
    }

    public void MarkVerified(DateTime now)
    {
        IsActive = true;
        VerifiedAt = now;
        FailedAttempts = 0;
        LockedUntil = null;
    }

    public void Deactivate() => IsActive = false;

    public void RegisterUse(DateTime now)
    {
        LastUsedAt = now;
        FailedAttempts = 0;
    }

    public bool IsLocked(DateTime now) => LockedUntil is { } until && until > now;

    public bool RegisterFailedAttempt(int maxAttempts, TimeSpan lockoutDuration, DateTime now)
    {
        FailedAttempts++;
        if (FailedAttempts < maxAttempts) return false;

        LockedUntil = now + lockoutDuration;
        FailedAttempts = 0;
        return true;
    }
}
