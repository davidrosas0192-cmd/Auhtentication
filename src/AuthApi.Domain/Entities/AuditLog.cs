using AuthApi.Domain.Enums;

namespace AuthApi.Domain.Entities;

public sealed class AuditLog
{
    private AuditLog() { }

    public Guid Id { get; private set; }
    public Guid? ActorUserId { get; private set; }
    public AuditAction Action { get; private set; }
    public string? Entity { get; private set; }
    public string? EntityId { get; private set; }
    public string? Metadata { get; private set; }
    public string? IpAddress { get; private set; }
    public string? UserAgent { get; private set; }
    public DateTime CreatedAt { get; private set; }

    public static AuditLog Create(AuditAction action, Guid? actorUserId, string? entity, string? entityId, string? metadata, string? ip, string? userAgent, DateTime now) => new()
    {
        Id = Guid.CreateVersion7(),
        Action = action,
        ActorUserId = actorUserId,
        Entity = entity,
        EntityId = entityId,
        Metadata = metadata,
        IpAddress = ip,
        UserAgent = userAgent,
        CreatedAt = now
    };
}
