using System.Text.Json;
using AuthApi.Application.Abstractions;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;

namespace AuthApi.Application.Common;

public interface IAuditService
{
    /// <summary>Encola el registro; se persiste con el siguiente <c>SaveChanges</c> del caso de uso.</summary>
    void Write(AuditAction action, Guid? actorUserId, string? entity = null, string? entityId = null, object? metadata = null);
}

public sealed class AuditService(IAuditLogRepository repository, ICurrentRequest request, TimeProvider clock) : IAuditService
{
    private const int MaxUserAgentLength = 512;

    public void Write(AuditAction action, Guid? actorUserId, string? entity = null, string? entityId = null, object? metadata = null)
    {
        var userAgent = request.UserAgent is { Length: > MaxUserAgentLength } ua ? ua[..MaxUserAgentLength] : request.UserAgent;
        repository.Add(AuditLog.Create(
            action,
            actorUserId,
            entity,
            entityId,
            metadata is null ? null : JsonSerializer.Serialize(metadata),
            request.IpAddress,
            userAgent,
            clock.GetUtcNow().UtcDateTime));
    }
}
