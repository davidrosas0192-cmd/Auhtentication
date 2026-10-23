using System.Net;
using AuthApi.Domain.Enums;
using AuthApi.IntegrationTests.Support;
using Microsoft.EntityFrameworkCore;

namespace AuthApi.IntegrationTests;

public sealed class LoginTests : IClassFixture<AuthApiFactory>
{
    private readonly AuthApiFactory _factory;
    private readonly ApiClient _api;

    public LoginTests(AuthApiFactory factory)
    {
        _factory = factory;
        _api = new ApiClient(factory.CreateClient());
    }

    // SDD §5.1
    [Fact]
    public async Task Login_without_mfa_returns_access_token_and_secure_refresh_cookie()
    {
        await _factory.SeedUserAsync("plain.user");

        var response = await _api.LoginAsync("plain.user");

        Assert.Equal(HttpStatusCode.OK, response.Status);
        Assert.Equal("Authenticated", response.Str("status"));
        Assert.NotNull(response.Str("accessToken"));
        Assert.False(response.Has("refreshToken"));

        var cookie = response.SetCookieHeader!.ToLowerInvariant();
        Assert.Contains("httponly", cookie);
        Assert.Contains("secure", cookie);
        Assert.Contains("samesite=strict", cookie);
        Assert.NotNull(response.RefreshCookie);
    }

    [Fact]
    public async Task Login_is_case_insensitive_on_username_and_hides_which_credential_failed()
    {
        await _factory.SeedUserAsync("CaseUser");

        Assert.Equal(HttpStatusCode.OK, (await _api.LoginAsync("caseuser")).Status);

        var wrongPassword = await _api.LoginAsync("CaseUser", "Wr0ng!Password");
        var unknownUser = await _api.LoginAsync("nobody.here", "Wr0ng!Password");
        Assert.Equal(HttpStatusCode.Unauthorized, wrongPassword.Status);
        Assert.Equal(HttpStatusCode.Unauthorized, unknownUser.Status);
        Assert.Equal(wrongPassword.Str("detail"), unknownUser.Str("detail"));
    }

    // SDD §5.2
    [Fact]
    public async Task Login_with_mfa_requires_second_factor_and_defaults_to_most_recently_used_channel()
    {
        var userId = await _factory.SeedUserAsync("mfa.user");
        var now = _factory.Clock.GetUtcNow().UtcDateTime;
        await _factory.SeedMfaAsync(userId,
            (MfaChannelType.Email, "mfa.user@example.com", now.AddDays(-5)),
            (MfaChannelType.Sms, "+15551230001", now.AddDays(-1)));

        var login = await _api.LoginAsync("mfa.user");
        Assert.Equal("MfaRequired", login.Str("status"));
        Assert.False(login.Has("accessToken"));
        Assert.Null(login.RefreshCookie);
        var mfaToken = login.Str("mfaLoginToken")!;

        var options = await _api.GetAsync("/api/auth/mfa/options", mfaToken);
        Assert.Equal("Sms", options.Str("defaultChannel"));

        var send = await _api.PostAsync("/api/auth/mfa/send", new { }, mfaToken);
        Assert.Equal(HttpStatusCode.OK, send.Status);
        Assert.Single(_factory.Notifier.Sms, m => m.To == "+15551230001");

        var wrong = await _api.PostAsync("/api/auth/mfa/verify", new { code = "000000" }, mfaToken);
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.Status);

        var code = _factory.Notifier.LastOtpFor("+15551230001");
        var verify = await _api.PostAsync("/api/auth/mfa/verify", new { code }, mfaToken);
        Assert.Equal(HttpStatusCode.OK, verify.Status);
        Assert.NotNull(verify.Str("accessToken"));
        Assert.NotNull(verify.RefreshCookie);

        // El mfaLoginToken es de un solo uso.
        var replay = await _api.GetAsync("/api/auth/mfa/options", mfaToken);
        Assert.Equal(HttpStatusCode.Unauthorized, replay.Status);
    }

    [Fact]
    public async Task Mfa_send_can_target_an_explicit_channel()
    {
        var userId = await _factory.SeedUserAsync("explicit.channel");
        var now = _factory.Clock.GetUtcNow().UtcDateTime;
        await _factory.SeedMfaAsync(userId,
            (MfaChannelType.Email, "explicit.channel@example.com", now),
            (MfaChannelType.Sms, "+15551230002", null));

        var mfaToken = (await _api.LoginAsync("explicit.channel")).Str("mfaLoginToken")!;
        var send = await _api.PostAsync("/api/auth/mfa/send", new { channel = "Sms" }, mfaToken);

        Assert.Equal(HttpStatusCode.OK, send.Status);
        Assert.Contains(_factory.Notifier.Sms, m => m.To == "+15551230002");
    }

    [Fact]
    public async Task Otp_channel_locks_after_too_many_wrong_codes()
    {
        var userId = await _factory.SeedUserAsync("otp.lock");
        await _factory.SeedMfaAsync(userId, (MfaChannelType.Email, "otp.lock@example.com", null));

        var mfaToken = (await _api.LoginAsync("otp.lock")).Str("mfaLoginToken")!;
        await _api.PostAsync("/api/auth/mfa/send", new { }, mfaToken);

        HttpStatusCode last = default;
        for (var i = 0; i < 10; i++)
            last = (await _api.PostAsync("/api/auth/mfa/verify", new { code = "000000" }, mfaToken)).Status;

        Assert.Equal(HttpStatusCode.Locked, last);
    }

    // SDD §5.3
    [Fact]
    public async Task Temporary_password_blocks_mfa_until_changed_then_flow_continues()
    {
        var userId = await _factory.SeedUserAsync("temp.mfa", temporaryPassword: true);
        await _factory.SeedMfaAsync(userId, (MfaChannelType.Email, "temp.mfa@example.com", null));
        var stampBefore = await _factory.WithDbAsync(db => db.Users.Where(u => u.Id == userId).Select(u => u.SecurityStamp).SingleAsync());

        var login = await _api.LoginAsync("temp.mfa");
        Assert.Equal("PasswordChangeRequired", login.Str("status"));
        Assert.NotNull(login.Str("passwordChangeToken"));
        Assert.False(login.Has("mfaLoginToken"));
        Assert.False(login.Has("accessToken"));
        var changeToken = login.Str("passwordChangeToken")!;

        // Un token de propósito distinto no sirve para otros endpoints.
        Assert.Equal(HttpStatusCode.Forbidden, (await _api.GetAsync("/api/auth/mfa/options", changeToken)).Status);

        var weak = await _api.PostAsync("/api/auth/password/change-temporary", new { newPassword = "weak" }, changeToken);
        Assert.Equal(HttpStatusCode.BadRequest, weak.Status);

        var changed = await _api.PostAsync("/api/auth/password/change-temporary", new { newPassword = "N3w!Secure#Pass" }, changeToken);
        Assert.Equal(HttpStatusCode.OK, changed.Status);
        Assert.Equal("MfaRequired", changed.Str("status"));

        var (temporary, stampAfter) = await _factory.WithDbAsync(async db =>
        {
            var u = await db.Users.SingleAsync(x => x.Id == userId);
            return (u.TemporaryPassword, u.SecurityStamp);
        });
        Assert.False(temporary);
        Assert.NotEqual(stampBefore, stampAfter);

        // one-time: el mismo token no puede volver a usarse.
        var replay = await _api.PostAsync("/api/auth/password/change-temporary", new { newPassword = "An0ther!Secure#Pass" }, changeToken);
        Assert.Equal(HttpStatusCode.Unauthorized, replay.Status);
    }

    [Fact]
    public async Task Temporary_password_without_mfa_issues_session_after_change()
    {
        await _factory.SeedUserAsync("temp.plain", temporaryPassword: true);
        var changeToken = (await _api.LoginAsync("temp.plain")).Str("passwordChangeToken")!;

        var changed = await _api.PostAsync("/api/auth/password/change-temporary", new { newPassword = "N3w!Secure#Pass" }, changeToken);

        Assert.Equal("Authenticated", changed.Str("status"));
        Assert.NotNull(changed.RefreshCookie);
        Assert.Equal(HttpStatusCode.OK, (await _api.LoginAsync("temp.plain", "N3w!Secure#Pass")).Status);
    }

    [Fact]
    public async Task Account_locks_after_max_attempts_and_unlocks_after_the_configured_duration()
    {
        await _factory.SeedUserAsync("lock.me");

        for (var i = 0; i < 4; i++)
            Assert.Equal(HttpStatusCode.Unauthorized, (await _api.LoginAsync("lock.me", "Wr0ng!Password")).Status);

        Assert.Equal(HttpStatusCode.Locked, (await _api.LoginAsync("lock.me", "Wr0ng!Password")).Status);
        // Incluso con la password correcta mientras dure el bloqueo.
        Assert.Equal(HttpStatusCode.Locked, (await _api.LoginAsync("lock.me")).Status);

        _factory.Clock.Advance(TimeSpan.FromMinutes(16));
        Assert.Equal(HttpStatusCode.OK, (await _api.LoginAsync("lock.me")).Status);

        var locked = await _factory.WithDbAsync(db => db.AuditLogs.AnyAsync(a => a.Action == AuditAction.AccountLocked));
        Assert.True(locked);
    }

    [Fact]
    public async Task Inactive_user_cannot_login()
    {
        await _factory.SeedUserAsync("inactive.user", active: false);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.LoginAsync("inactive.user")).Status);
    }
}
