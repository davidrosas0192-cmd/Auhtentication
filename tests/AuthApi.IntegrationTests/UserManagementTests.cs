using System.Net;
using AuthApi.Domain.Constants;
using AuthApi.Domain.Enums;
using AuthApi.IntegrationTests.Support;
using Microsoft.EntityFrameworkCore;

namespace AuthApi.IntegrationTests;

public sealed class UserManagementTests : IClassFixture<AuthApiFactory>
{
    private readonly AuthApiFactory _factory;
    private readonly ApiClient _api;

    public UserManagementTests(AuthApiFactory factory)
    {
        _factory = factory;
        _api = new ApiClient(factory.CreateClient());
    }

    private static object NewUser(string username, string? role = null) => new
    {
        username,
        email = $"{username}@example.com",
        firstName = "New",
        lastName = "User",
        role
    };

    // SDD §5.7
    [Fact]
    public async Task UserAdmin_cannot_assign_roles_when_creating_users()
    {
        await _factory.SeedUserAsync("useradmin.a", Roles.UserAdmin);
        var token = await _api.AccessTokenAsync("useradmin.a");

        var created = await _api.PostAsync("/api/users", NewUser("created.by.ua", Roles.Administrator), token);

        Assert.Equal(HttpStatusCode.Created, created.Status);
        Assert.Equal(Roles.User, created.Json.GetProperty("user").GetProperty("role").GetString());
        Assert.Equal(Roles.User, await _factory.WithDbAsync(db => db.Users.Where(u => u.Username == "created.by.ua").Select(u => u.Role).SingleAsync()));
    }

    [Fact]
    public async Task UserAdmin_cannot_change_roles_nor_touch_privileged_users()
    {
        await _factory.SeedUserAsync("useradmin.b", Roles.UserAdmin);
        var adminId = await _factory.SeedUserAsync("some.admin", Roles.Administrator);
        var plainId = await _factory.SeedUserAsync("some.plain");
        var token = await _api.AccessTokenAsync("useradmin.b");

        var promote = await _api.PutAsync($"/api/users/{plainId}",
            new { email = "some.plain@example.com", firstName = "A", lastName = "B", role = Roles.Administrator }, token);
        Assert.Equal(HttpStatusCode.Forbidden, promote.Status);

        Assert.Equal(HttpStatusCode.Forbidden, (await _api.GetAsync($"/api/users/{adminId}", token)).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await _api.DeleteAsync($"/api/users/{adminId}", token)).Status);

        var list = await _api.GetAsync("/api/users", token);
        Assert.Equal(HttpStatusCode.OK, list.Status);
        Assert.All(list.Json.GetProperty("items").EnumerateArray(), u => Assert.Equal(Roles.User, u.GetProperty("role").GetString()));
    }

    [Fact]
    public async Task Administrator_can_assign_roles_and_the_change_is_audited()
    {
        await _factory.SeedUserAsync("admin.roles", Roles.Administrator);
        var targetId = await _factory.SeedUserAsync("promote.me");
        var token = await _api.AccessTokenAsync("admin.roles");

        var update = await _api.PutAsync($"/api/users/{targetId}",
            new { email = "promote.me@example.com", firstName = "A", lastName = "B", role = Roles.UserAdmin }, token);

        Assert.Equal(HttpStatusCode.OK, update.Status);
        Assert.Equal(Roles.UserAdmin, update.Str("role"));
        Assert.True(await _factory.WithDbAsync(db => db.AuditLogs.AnyAsync(a => a.Action == AuditAction.RoleChanged && a.EntityId == targetId.ToString())));
    }

    [Fact]
    public async Task Administrator_cannot_create_unknown_roles_or_duplicate_users()
    {
        await _factory.SeedUserAsync("admin.dups", Roles.Administrator);
        var token = await _api.AccessTokenAsync("admin.dups");

        Assert.Equal(HttpStatusCode.BadRequest, (await _api.PostAsync("/api/users", NewUser("bad.role", "Root"), token)).Status);
        Assert.Equal(HttpStatusCode.Created, (await _api.PostAsync("/api/users", NewUser("dup.user"), token)).Status);
        Assert.Equal(HttpStatusCode.Conflict, (await _api.PostAsync("/api/users", NewUser("DUP.USER"), token)).Status);
    }

    [Fact]
    public async Task Created_user_gets_a_generated_temporary_password_that_must_be_changed()
    {
        await _factory.SeedUserAsync("admin.create", Roles.Administrator);
        var token = await _api.AccessTokenAsync("admin.create");

        var created = await _api.PostAsync("/api/users", NewUser("fresh.user"), token);
        var generated = created.Str("generatedPassword")!;
        Assert.NotNull(generated);

        var login = await _api.LoginAsync("fresh.user", generated);
        Assert.Equal("PasswordChangeRequired", login.Str("status"));
    }

    // SDD §5.9
    [Fact]
    public async Task Enabling_sso_on_a_user_with_mfa_is_a_conflict()
    {
        await _factory.SeedUserAsync("admin.sso", Roles.Administrator);
        var userId = await _factory.SeedUserAsync("mfa.sso");
        await _factory.SeedMfaAsync(userId, (MfaChannelType.Email, "mfa.sso@example.com", null));
        var token = await _api.AccessTokenAsync("admin.sso");

        var response = await _api.PutAsync($"/api/users/{userId}",
            new { email = "mfa.sso@example.com", firstName = "A", lastName = "B", isSsoEnabled = true }, token);

        Assert.Equal(HttpStatusCode.Conflict, response.Status);
        Assert.Contains("MFA y SSO", response.Str("detail"));
        Assert.False(await _factory.WithDbAsync(db => db.Users.Where(u => u.Id == userId).Select(u => u.IsSsoEnabled).SingleAsync()));
    }

    [Fact]
    public async Task Deactivation_is_logical_reversible_and_kills_existing_sessions()
    {
        await _factory.SeedUserAsync("admin.deactivate", Roles.Administrator);
        var victimId = await _factory.SeedUserAsync("victim.user");
        var adminToken = await _api.AccessTokenAsync("admin.deactivate");
        var victim = await _api.LoginAsync("victim.user");

        Assert.Equal(HttpStatusCode.NoContent, (await _api.DeleteAsync($"/api/users/{victimId}", adminToken)).Status);

        Assert.True(await _factory.WithDbAsync(db => db.Users.AnyAsync(u => u.Id == victimId && !u.IsActive)));
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.GetAsync("/api/test/user-only", victim.AccessToken)).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.PostAsync("/api/auth/refresh", refreshCookie: victim.RefreshCookie)).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.LoginAsync("victim.user")).Status);

        Assert.Equal(HttpStatusCode.OK, (await _api.PutAsync($"/api/users/{victimId}/activate", new { }, adminToken)).Status);
        Assert.Equal(HttpStatusCode.OK, (await _api.LoginAsync("victim.user")).Status);
    }

    [Fact]
    public async Task Administrator_cannot_deactivate_or_demote_themselves()
    {
        var adminId = await _factory.SeedUserAsync("admin.self", Roles.Administrator);
        var token = await _api.AccessTokenAsync("admin.self");

        Assert.Equal(HttpStatusCode.Conflict, (await _api.DeleteAsync($"/api/users/{adminId}", token)).Status);
        Assert.Equal(HttpStatusCode.Conflict, (await _api.PutAsync($"/api/users/{adminId}",
            new { email = "admin.self@example.com", firstName = "A", lastName = "B", role = Roles.User }, token)).Status);
    }

    [Fact]
    public async Task Revoke_sessions_invalidates_refresh_and_access_tokens_of_the_target()
    {
        await _factory.SeedUserAsync("admin.revoke", Roles.Administrator);
        var targetId = await _factory.SeedUserAsync("revoked.user");
        var adminToken = await _api.AccessTokenAsync("admin.revoke");
        var target = await _api.LoginAsync("revoked.user");

        Assert.Equal(HttpStatusCode.NoContent, (await _api.PostAsync($"/api/users/{targetId}/revoke-sessions", bearer: adminToken)).Status);

        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.PostAsync("/api/auth/refresh", refreshCookie: target.RefreshCookie)).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.GetAsync("/api/test/user-only", target.AccessToken)).Status);
        Assert.Equal(HttpStatusCode.OK, (await _api.LoginAsync("revoked.user")).Status);
    }

    [Fact]
    public async Task Plain_users_cannot_manage_users()
    {
        await _factory.SeedUserAsync("plain.manager");
        var token = await _api.AccessTokenAsync("plain.manager");

        Assert.Equal(HttpStatusCode.Forbidden, (await _api.GetAsync("/api/users", token)).Status);
    }
}
