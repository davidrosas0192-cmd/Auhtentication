namespace AuthApi.Domain.Entities;

/// <summary>
/// Registro de tokens de propósito único ya consumidos (one-time use, spec §9.3).
/// La PK sobre <c>Jti</c> hace atómica la garantía incluso con peticiones concurrentes.
/// </summary>
public sealed class ConsumedToken
{
    private ConsumedToken() { }

    public string Jti { get; private set; } = default!;
    public Guid UserId { get; private set; }
    public string Purpose { get; private set; } = default!;
    public DateTime ConsumedAt { get; private set; }
    public DateTime ExpiresAt { get; private set; }

    public static ConsumedToken Create(string jti, Guid userId, string purpose, DateTime now, DateTime expiresAt) => new()
    {
        Jti = jti,
        UserId = userId,
        Purpose = purpose,
        ConsumedAt = now,
        ExpiresAt = expiresAt
    };
}
