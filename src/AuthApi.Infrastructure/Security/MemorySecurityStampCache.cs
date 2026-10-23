using AuthApi.Application.Abstractions;
using AuthApi.Application.Options;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace AuthApi.Infrastructure.Security;

public sealed class MemorySecurityStampCache(IMemoryCache cache, IOptions<JwtOptions> options) : ISecurityStampCache
{
    private readonly TimeSpan _ttl = TimeSpan.FromSeconds(options.Value.SecurityStampCacheSeconds);

    public bool TryGet(Guid userId, out SecurityStampEntry entry) =>
        cache.TryGetValue(Key(userId), out entry!);

    public void Set(Guid userId, SecurityStampEntry entry)
    {
        if (_ttl > TimeSpan.Zero)
            cache.Set(Key(userId), entry, _ttl);
    }

    public void Invalidate(Guid userId) => cache.Remove(Key(userId));

    private static string Key(Guid userId) => $"sst:{userId:N}";
}
