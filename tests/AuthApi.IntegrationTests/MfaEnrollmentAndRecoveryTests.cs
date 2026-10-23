using System.Net;
using AuthApi.Application.Security;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;
using AuthApi.IntegrationTests.Support;
using Microsoft.EntityFrameworkCore;

namespace AuthApi.IntegrationTests;

public sealed class MfaEnrollmentAndRecoveryTests : IClassFixture<AuthApiFactory>
{
    private readonly AuthApiFactory _factory;
    private readonly ApiClient _api;

    public MfaEnrollmentAndRecoveryTests(AuthApiFactory factory)
    {
        _factory = factory;
        _api = new ApiClient(factory.CreateClient());
    }

    [Fact]
    public async Task Full_enrollment_enables_mfa_and_returns_recovery_codes_only_once()
    {
        var userId = await _factory.SeedUserAsync("enroll.user");
        var access = await _api.AccessTokenAsync("enroll.user");

        var start = await _api.PostAsync("/api/mfa/channels/email/setup/start", new { }, access);
        Assert.Equal(HttpStatusCode.OK, start.Status);

        var wrong = await _api.PostAsync("/api/mfa/channels/email/setup/complete", new { code = "000000" }, access);
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.Status);

        var code = _factory.Notifier.LastOtpFor("enroll.user@example.com");
        var complete = await _api.PostAsync("/api/mfa/channels/email/setup/complete", new { code }, access);
        Assert.Equal(HttpStatusCode.OK, complete.Status);
        var enrollmentToken = complete.Str("enrollmentToken")!;

        // El enrollmentToken no sirve como access token.
        Assert.Equal(HttpStatusCode.Forbidden, (await _api.GetAsync("/api/passkeys", enrollmentToken)).Status);

        var finish = await _api.PostAsync("/api/mfa/enrollment/finish", new { }, enrollmentToken);
        Assert.Equal(HttpStatusCode.OK, finish.Status);
        Assert.NotNull(finish.Str("accessToken"));
        Assert.NotNull(finish.RefreshCookie);
        Assert.Equal(8, finish.Json.GetProperty("recoveryCodes").GetArrayLength());

        Assert.True(await _factory.WithDbAsync(db => db.Users.Where(u => u.Id == userId).Select(u => u.IsMfaEnabled).SingleAsync()));
        Assert.Equal(8, await _factory.WithDbAsync(db => db.RecoveryCodes.CountAsync(c => c.UserId == userId)));

        // one-time: el enrollmentToken ya no puede reutilizarse.
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.PostAsync("/api/mfa/enrollment/finish", new { }, enrollmentToken)).Status);

        // A partir de ahora el login exige segundo factor.
        Assert.Equal("MfaRequired", (await _api.LoginAsync("enroll.user")).Str("status"));
    }

    [Fact]
    public async Task Finish_without_a_verified_factor_is_rejected()
    {
        await _factory.SeedUserAsync("nofactor.user");
        var access = await _api.AccessTokenAsync("nofactor.user");

        // Un access token no es un enrollmentToken.
        Assert.Equal(HttpStatusCode.Forbidden, (await _api.PostAsync("/api/mfa/enrollment/finish", new { }, access)).Status);
    }

    [Fact]
    public async Task Sms_setup_requires_an_e164_destination()
    {
        await _factory.SeedUserAsync("sms.user");
        var access = await _api.AccessTokenAsync("sms.user");

        Assert.Equal(HttpStatusCode.BadRequest, (await _api.PostAsync("/api/mfa/channels/sms/setup/start", new { }, access)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await _api.PostAsync("/api/mfa/channels/sms/setup/start", new { destination = "555-1234" }, access)).Status);
        Assert.Equal(HttpStatusCode.OK, (await _api.PostAsync("/api/mfa/channels/sms/setup/start", new { destination = "+15551239999" }, access)).Status);
        Assert.Contains(_factory.Notifier.Sms, m => m.To == "+15551239999");
    }

    // SDD §5.5
    [Fact]
    public async Task Using_a_recovery_code_resets_mfa_and_revokes_sessions()
    {
        var userId = await _factory.SeedUserAsync("recover.user");
        await _factory.SeedMfaAsync(userId, (MfaChannelType.Email, "recover.user@example.com", null));
        const string plainCode = "12345678";
        await _factory.WithDbAsync(async db =>
        {
            var now = _factory.Clock.GetUtcNow().UtcDateTime;
            db.Passkeys.Add(UserPasskey.Create(userId, "Laptop", "cred-1", "pk", 0, now));
            db.RecoveryCodes.Add(RecoveryCode.Create(userId, Hashing.HashCode(userId, plainCode), now));
            db.RecoveryCodes.Add(RecoveryCode.Create(userId, Hashing.HashCode(userId, "87654321"), now));
            await db.SaveChangesAsync();
        });

        // Sesión previa (MFA habilitado => se obtiene vía OTP).
        var mfaToken = (await _api.LoginAsync("recover.user")).Str("mfaLoginToken")!;
        await _api.PostAsync("/api/auth/mfa/send", new { }, mfaToken);
        var session = await _api.PostAsync("/api/auth/mfa/verify",
            new { code = _factory.Notifier.LastOtpFor("recover.user@example.com") }, mfaToken);
        var oldRefresh = session.RefreshCookie!;

        var used = await _api.PostAsync("/api/mfa/recovery-codes/use", new { username = "recover.user", code = plainCode });
        Assert.Equal(HttpStatusCode.OK, used.Status);
        var resetToken = used.Str("mfaResetToken")!;

        await _factory.WithDbAsync(async db =>
        {
            Assert.NotNull((await db.RecoveryCodes.Where(c => c.UserId == userId).ToListAsync()).Single(c => c.UsedAt != null));
            Assert.All(await db.MfaChannels.Where(c => c.UserId == userId).ToListAsync(), c => Assert.False(c.IsActive));
            Assert.All(await db.Passkeys.Where(p => p.UserId == userId).ToListAsync(), p => Assert.False(p.IsActive));
            Assert.All(await db.RefreshTokens.Where(t => t.UserId == userId).ToListAsync(),
                t => Assert.Equal(RevokedReason.RecoveryCodeUsed, t.RevokedReason));
            Assert.False((await db.Users.SingleAsync(u => u.Id == userId)).IsMfaEnabled);
        });
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.PostAsync("/api/auth/refresh", refreshCookie: oldRefresh)).Status);

        // El mismo código no puede usarse dos veces.
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await _api.PostAsync("/api/mfa/recovery-codes/use", new { username = "recover.user", code = plainCode })).Status);

        // El token limitado permite reconfigurar MFA desde cero, pero no sirve para nada más...
        Assert.Equal(HttpStatusCode.Forbidden, (await _api.GetAsync("/api/passkeys", resetToken)).Status);

        var restart = await _api.PostAsync("/api/mfa/channels/email/setup/start", new { }, resetToken);
        Assert.Equal(HttpStatusCode.OK, restart.Status);
        var complete = await _api.PostAsync("/api/mfa/channels/email/setup/complete",
            new { code = _factory.Notifier.LastOtpFor("recover.user@example.com") }, resetToken);
        Assert.Equal(HttpStatusCode.OK, complete.Status);

        // ...y al completar el setup se consume (lo reemplaza el enrollmentToken).
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await _api.PostAsync("/api/mfa/channels/email/setup/start", new { }, resetToken)).Status);

        var finish = await _api.PostAsync("/api/mfa/enrollment/finish", new { }, complete.Str("enrollmentToken"));
        Assert.Equal(HttpStatusCode.OK, finish.Status);
        // Los recovery codes ya existían: no se regeneran (INV-5).
        Assert.False(finish.Has("recoveryCodes"));
    }

    [Fact]
    public async Task Wrong_recovery_codes_lock_the_account_and_never_reveal_whether_the_user_exists()
    {
        await _factory.SeedUserAsync("brute.recovery");

        var unknown = await _api.PostAsync("/api/mfa/recovery-codes/use", new { username = "ghost.user", code = "11111111" });
        Assert.Equal(HttpStatusCode.Unauthorized, unknown.Status);

        HttpStatusCode last = default;
        for (var i = 0; i < 5; i++)
            last = (await _api.PostAsync("/api/mfa/recovery-codes/use", new { username = "brute.recovery", code = "11111111" })).Status;
        Assert.Equal(HttpStatusCode.Locked, last);
    }

    // SDD §5.6
    [Fact]
    public async Task Generating_recovery_codes_when_they_already_exist_returns_409_and_creates_nothing()
    {
        var userId = await _factory.SeedUserAsync("has.codes");
        await _factory.WithDbAsync(async db =>
        {
            var now = _factory.Clock.GetUtcNow().UtcDateTime;
            for (var i = 0; i < 8; i++)
            {
                var code = RecoveryCode.Create(userId, Hashing.HashCode(userId, $"1000000{i}"), now);
                if (i < 3) code.MarkUsed(now);
                db.RecoveryCodes.Add(code);
            }

            await db.SaveChangesAsync();
        });
        var access = await _api.AccessTokenAsync("has.codes");

        var generate = await _api.PostAsync("/api/mfa/recovery-codes/generate", new { }, access);

        Assert.Equal(HttpStatusCode.Conflict, generate.Status);
        Assert.Equal(8, await _factory.WithDbAsync(db => db.RecoveryCodes.CountAsync(c => c.UserId == userId)));

        var remaining = await _api.GetAsync("/api/mfa/recovery-codes/remaining-count", access);
        Assert.Equal(5, remaining.Json.GetProperty("remaining").GetInt32());
    }

    [Fact]
    public async Task Generating_recovery_codes_for_the_first_time_returns_eight_codes()
    {
        await _factory.SeedUserAsync("first.codes");
        var access = await _api.AccessTokenAsync("first.codes");

        var generate = await _api.PostAsync("/api/mfa/recovery-codes/generate", new { }, access);

        Assert.Equal(HttpStatusCode.OK, generate.Status);
        Assert.Equal(8, generate.Json.GetProperty("recoveryCodes").GetArrayLength());
        Assert.Equal(HttpStatusCode.Conflict, (await _api.PostAsync("/api/mfa/recovery-codes/generate", new { }, access)).Status);
    }
}
