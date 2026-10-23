using AuthApi.Domain.Enums;

namespace AuthApi.Domain.Entities;

/// <summary>Ceremonia FIDO2 respaldada en servidor (challenge + opciones originales, con expiración).</summary>
public sealed class Fido2Transaction
{
    private Fido2Transaction() { }

    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public string Challenge { get; private set; } = default!;
    public string OptionsJson { get; private set; } = default!;
    public Fido2TransactionType Type { get; private set; }
    public int Attempts { get; private set; }
    public DateTime ExpiresAt { get; private set; }
    public DateTime CreatedAt { get; private set; }

    public static Fido2Transaction Create(Guid userId, string challenge, string optionsJson, Fido2TransactionType type, DateTime expiresAt, DateTime now) => new()
    {
        Id = Guid.CreateVersion7(),
        UserId = userId,
        Challenge = challenge,
        OptionsJson = optionsJson,
        Type = type,
        ExpiresAt = expiresAt,
        CreatedAt = now
    };

    public bool IsUsable(DateTime now) => ExpiresAt > now;

    public void RegisterFailure() => Attempts++;
}
