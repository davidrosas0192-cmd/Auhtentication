using System.Net;
using AuthApi.Domain.Constants;
using AuthApi.Domain.Enums;
using AuthApi.IntegrationTests.Support;
using Microsoft.EntityFrameworkCore;

namespace AuthApi.IntegrationTests;

public sealed class PasswordResetTests : IClassFixture<AuthApiFactory>
{
    private readonly AuthApiFactory _factory;
    private readonly ApiClient _api;

    public PasswordResetTests(AuthApiFactory factory)
    {
        _factory = factory;
        _api = new ApiClient(factory.CreateClient());
    }

    // SDD §5.8
    [Fact]
    public async Task Forgot_password_does_not_reveal_whether_the_user_exists()
    {
        await _factory.SeedUserAsync("forgot.known");
        var emailsBefore = _factory.Notifier.Emails.Count;

        var unknown = await _api.PostAsync("/api/auth/password/forgot", new { username = "forgot.unknown" });
        Assert.Equal(HttpStatusCode.OK, unknown.Status);
        Assert.Equal(emailsBefore, _factory.Notifier.Emails.Count);

        var known = await _api.PostAsync("/api/auth/password/forgot", new { username = "forgot.known" });
        Assert.Equal(HttpStatusCode.OK, known.Status);
        Assert.Equal(emailsBefore + 1, _factory.Notifier.Emails.Count);
        Assert.Equal(unknown.Json.ToString(), known.Json.ToString());
    }

    [Fact]
    public async Task Reset_changes_the_password_revokes_sessions_and_the_token_is_single_use()
    {
        await _factory.SeedUserAsync("reset.user");
        var session = await _api.LoginAsync("reset.user");
        await _api.PostAsync("/api/auth/password/forgot", new { username = "reset.user" });
        var token = _factory.Notifier.LastResetTokenFor("reset.user@example.com");

        var weak = await _api.PostAsync("/api/auth/password/reset", new { token, newPassword = "weak" });
        Assert.Equal(HttpStatusCode.BadRequest, weak.Status);

        var reset = await _api.PostAsync("/api/auth/password/reset", new { token, newPassword = "Reset!Passw0rd#9" });
        Assert.Equal(HttpStatusCode.NoContent, reset.Status);

        Assert.Equal(HttpStatusCode.OK, (await _api.LoginAsync("reset.user", "Reset!Passw0rd#9")).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.LoginAsync("reset.user")).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.PostAsync("/api/auth/refresh", refreshCookie: session.RefreshCookie)).Status);
        Assert.True(await _factory.WithDbAsync(db => db.RefreshTokens.AnyAsync(t => t.RevokedReason == RevokedReason.PasswordChanged)));

        var replay = await _api.PostAsync("/api/auth/password/reset", new { token, newPassword = "An0ther!Passw0rd#9" });
        Assert.Equal(HttpStatusCode.Unauthorized, replay.Status);
    }

    [Fact]
    public async Task Reset_rejects_tokens_of_other_purposes_and_garbage()
    {
        await _factory.SeedUserAsync("reset.purpose");
        var accessToken = await _api.AccessTokenAsync("reset.purpose");

        Assert.Equal(HttpStatusCode.Unauthorized,
            (await _api.PostAsync("/api/auth/password/reset", new { token = accessToken, newPassword = "Reset!Passw0rd#9" })).Status);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await _api.PostAsync("/api/auth/password/reset", new { token = "garbage", newPassword = "Reset!Passw0rd#9" })).Status);
    }

    [Fact]
    public async Task Reset_unlocks_a_locked_account()
    {
        await _factory.SeedUserAsync("reset.locked");
        for (var i = 0; i < 5; i++) await _api.LoginAsync("reset.locked", "Wr0ng!Password");
        Assert.Equal(HttpStatusCode.Locked, (await _api.LoginAsync("reset.locked")).Status);

        await _api.PostAsync("/api/auth/password/forgot", new { username = "reset.locked" });
        var token = _factory.Notifier.LastResetTokenFor("reset.locked@example.com");
        await _api.PostAsync("/api/auth/password/reset", new { token, newPassword = "Reset!Passw0rd#9" });

        Assert.Equal(HttpStatusCode.OK, (await _api.LoginAsync("reset.locked", "Reset!Passw0rd#9")).Status);
    }
}

public sealed class AuthorizationTests : IClassFixture<AuthApiFactory>
{
    private readonly AuthApiFactory _factory;
    private readonly ApiClient _api;

    public AuthorizationTests(AuthApiFactory factory)
    {
        _factory = factory;
        _api = new ApiClient(factory.CreateClient());
    }

    [Theory]
    [InlineData(Roles.Administrator, "admin-only", HttpStatusCode.OK)]
    [InlineData(Roles.Administrator, "user-admin-only", HttpStatusCode.Forbidden)]
    [InlineData(Roles.Administrator, "user-only", HttpStatusCode.Forbidden)]
    [InlineData(Roles.UserAdmin, "admin-only", HttpStatusCode.Forbidden)]
    [InlineData(Roles.UserAdmin, "user-admin-only", HttpStatusCode.OK)]
    [InlineData(Roles.User, "user-only", HttpStatusCode.OK)]
    [InlineData(Roles.User, "admin-only", HttpStatusCode.Forbidden)]
    public async Task Test_endpoints_enforce_roles(string role, string endpoint, HttpStatusCode expected)
    {
        var username = $"role.{role}.{endpoint}".ToLowerInvariant();
        await _factory.SeedUserAsync(username, role);
        var token = await _api.AccessTokenAsync(username);

        Assert.Equal(expected, (await _api.GetAsync($"/api/test/{endpoint}", token)).Status);
    }

    [Fact]
    public async Task Protected_endpoints_require_a_valid_token()
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.GetAsync("/api/test/user-only")).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.GetAsync("/api/test/user-only", "not-a-jwt")).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.GetAsync("/api/users")).Status);
    }

    [Fact]
    public async Task Purpose_tokens_cannot_be_used_as_access_tokens()
    {
        var userId = await _factory.SeedUserAsync("purpose.user");
        await _factory.SeedMfaAsync(userId, (MfaChannelType.Email, "purpose.user@example.com", null));
        var mfaToken = (await _api.LoginAsync("purpose.user")).Str("mfaLoginToken")!;

        Assert.Equal(HttpStatusCode.Forbidden, (await _api.GetAsync("/api/test/user-only", mfaToken)).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await _api.GetAsync("/api/users", mfaToken)).Status);
    }

    [Fact]
    public async Task Access_tokens_cannot_be_used_on_mfa_login_endpoints()
    {
        await _factory.SeedUserAsync("access.on.mfa");
        var access = await _api.AccessTokenAsync("access.on.mfa");

        Assert.Equal(HttpStatusCode.Forbidden, (await _api.GetAsync("/api/auth/mfa/options", access)).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await _api.PostAsync("/api/passkeys/register/options", new { }, access)).Status);
    }

    [Fact]
    public async Task Saml2_endpoints_respond_503_while_sso_is_disabled()
    {
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await _api.GetAsync("/api/saml2/metadata")).Status);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await _api.GetAsync("/api/saml2/login")).Status);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await _api.PostAsync("/api/saml2/acs")).Status);
    }

    [Fact]
    public async Task Seeded_initial_administrator_must_change_the_temporary_password()
    {
        var login = await _api.LoginAsync("admin", "admin");

        Assert.Equal(HttpStatusCode.OK, login.Status);
        Assert.Equal("PasswordChangeRequired", login.Str("status"));
    }

    [Fact]
    public async Task Errors_use_problem_details_without_stack_traces()
    {
        var response = await _api.LoginAsync("ghost", "Wr0ng!Password");

        Assert.Equal(HttpStatusCode.Unauthorized, response.Status);
        Assert.Equal(401, response.Json.GetProperty("status").GetInt32());
        Assert.DoesNotContain("   at ", response.Json.ToString());
    }
}
