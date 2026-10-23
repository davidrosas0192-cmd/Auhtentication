using System.Net;
using AuthApi.Domain.Enums;
using AuthApi.IntegrationTests.Support;
using Microsoft.EntityFrameworkCore;

namespace AuthApi.IntegrationTests;

public sealed class RefreshTokenTests : IClassFixture<AuthApiFactory>
{
    private readonly AuthApiFactory _factory;
    private readonly ApiClient _api;

    public RefreshTokenTests(AuthApiFactory factory)
    {
        _factory = factory;
        _api = new ApiClient(factory.CreateClient());
    }

    [Fact]
    public async Task Refresh_rotates_the_token_and_issues_a_new_access_token()
    {
        var userId = await _factory.SeedUserAsync("rotate.user");
        var r1 = (await _api.LoginAsync("rotate.user")).RefreshCookie!;

        var refreshed = await _api.PostAsync("/api/auth/refresh", refreshCookie: r1);

        Assert.Equal(HttpStatusCode.OK, refreshed.Status);
        Assert.NotNull(refreshed.Str("accessToken"));
        var r2 = refreshed.RefreshCookie!;
        Assert.NotEqual(r1, r2);

        var tokens = await _factory.WithDbAsync(db => db.RefreshTokens.Where(t => t.UserId == userId).ToListAsync());
        Assert.Equal(2, tokens.Count);
        Assert.Single(tokens, t => t.RevokedReason == RevokedReason.Rotated);
        Assert.Single(tokens.Select(t => t.FamilyId).Distinct());
    }

    // SDD §5.4
    [Fact]
    public async Task Reusing_a_rotated_refresh_token_revokes_the_whole_family()
    {
        var userId = await _factory.SeedUserAsync("reuse.victim");
        var r1 = (await _api.LoginAsync("reuse.victim")).RefreshCookie!;
        var r2 = (await _api.PostAsync("/api/auth/refresh", refreshCookie: r1)).RefreshCookie!;

        var attack = await _api.PostAsync("/api/auth/refresh", refreshCookie: r1);
        Assert.Equal(HttpStatusCode.Unauthorized, attack.Status);

        // R2 seguía vigente, pero la familia completa quedó revocada.
        var legit = await _api.PostAsync("/api/auth/refresh", refreshCookie: r2);
        Assert.Equal(HttpStatusCode.Unauthorized, legit.Status);

        var (tokens, reuseAudited) = await _factory.WithDbAsync(async db => (
            await db.RefreshTokens.Where(t => t.UserId == userId).ToListAsync(),
            await db.AuditLogs.AnyAsync(a => a.Action == AuditAction.RefreshTokenReuseDetected && a.ActorUserId == userId)));
        Assert.All(tokens, t => Assert.True(t.IsRevoked));
        Assert.Contains(tokens, t => t.RevokedReason == RevokedReason.ReuseDetected);
        Assert.True(reuseAudited);
    }

    [Fact]
    public async Task Refresh_without_cookie_or_with_garbage_is_unauthorized()
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.PostAsync("/api/auth/refresh")).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.PostAsync("/api/auth/refresh", refreshCookie: "garbage")).Status);
    }

    [Fact]
    public async Task Expired_refresh_token_is_rejected()
    {
        await _factory.SeedUserAsync("expired.refresh");
        var r1 = (await _api.LoginAsync("expired.refresh")).RefreshCookie!;

        _factory.Clock.Advance(TimeSpan.FromDays(8));

        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.PostAsync("/api/auth/refresh", refreshCookie: r1)).Status);
    }

    [Fact]
    public async Task Logout_revokes_the_current_refresh_token_and_clears_the_cookie()
    {
        await _factory.SeedUserAsync("logout.user");
        var r1 = (await _api.LoginAsync("logout.user")).RefreshCookie!;

        var logout = await _api.PostAsync("/api/auth/logout", refreshCookie: r1);

        Assert.Equal(HttpStatusCode.NoContent, logout.Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.PostAsync("/api/auth/refresh", refreshCookie: r1)).Status);
    }

    [Fact]
    public async Task Logout_all_revokes_every_family_of_the_user()
    {
        await _factory.SeedUserAsync("logout.all");
        var first = await _api.LoginAsync("logout.all");
        var second = await _api.LoginAsync("logout.all");

        var logoutAll = await _api.PostAsync("/api/auth/logout-all", bearer: first.AccessToken);
        Assert.Equal(HttpStatusCode.NoContent, logoutAll.Status);

        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.PostAsync("/api/auth/refresh", refreshCookie: first.RefreshCookie)).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.PostAsync("/api/auth/refresh", refreshCookie: second.RefreshCookie)).Status);
    }
}
