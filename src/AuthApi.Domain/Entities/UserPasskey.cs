namespace AuthApi.Domain.Entities;

public sealed class UserPasskey
{
    private UserPasskey() { }

    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public string DeviceName { get; private set; } = default!;
    public string CredentialId { get; private set; } = default!;
    public string PublicKey { get; private set; } = default!;
    public int SignCount { get; private set; }
    public bool IsActive { get; private set; }
    public DateTime CreatedAt { get; private set; }

    public static UserPasskey Create(Guid userId, string deviceName, string credentialId, string publicKey, int signCount, DateTime now) => new()
    {
        Id = Guid.CreateVersion7(),
        UserId = userId,
        DeviceName = deviceName,
        CredentialId = credentialId,
        PublicKey = publicKey,
        SignCount = signCount,
        IsActive = true,
        CreatedAt = now
    };

    public void UpdateSignCount(int signCount) => SignCount = signCount;

    public void Deactivate() => IsActive = false;
}
