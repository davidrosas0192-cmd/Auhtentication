using AuthApi.Domain.Constants;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Exceptions;

namespace AuthApi.UnitTests;

public sealed class UserDomainTests
{
    private static readonly DateTime Now = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    private static readonly UserProfile Profile = new("A", "B", null, null, null, null, null, null);

    private static User NewUser(string hash = "hash") => User.Create("jdoe", "jdoe@example.com", hash, Roles.User, Profile, false, Now);

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void INV1_a_user_cannot_exist_without_a_password_hash(string hash) =>
        Assert.Throws<BusinessRuleException>(() => NewUser(hash));

    [Fact]
    public void INV1_setting_an_empty_password_hash_is_rejected()
    {
        var user = NewUser();
        Assert.Throws<BusinessRuleException>(() => user.SetPassword("", temporary: false, Now));
    }

    [Fact]
    public void INV2_mfa_cannot_be_enabled_on_a_user_with_sso()
    {
        var user = NewUser();
        user.EnableSso(Now);

        Assert.Throws<BusinessRuleException>(() => user.EnableMfa(1, Now));
        Assert.False(user.IsMfaEnabled);
    }

    [Fact]
    public void INV2_sso_cannot_be_enabled_on_a_user_with_mfa()
    {
        var user = NewUser();
        user.EnableMfa(1, Now);

        var ex = Assert.Throws<BusinessRuleException>(() => user.EnableSso(Now));
        Assert.Contains("MFA y SSO", ex.Message);
    }

    [Fact]
    public void INV3_mfa_requires_at_least_one_verified_factor()
    {
        var user = NewUser();
        Assert.Throws<BusinessRuleException>(() => user.EnableMfa(0, Now));
        Assert.False(user.IsMfaEnabled);
    }

    [Fact]
    public void Password_change_rotates_the_security_stamp()
    {
        var user = NewUser();
        var before = user.SecurityStamp;

        user.SetPassword("new-hash", temporary: false, Now);

        Assert.NotEqual(before, user.SecurityStamp);
    }

    [Fact]
    public void Deactivation_is_reversible_and_rotates_the_stamp()
    {
        var user = NewUser();
        var before = user.SecurityStamp;

        user.Deactivate(Now);
        Assert.False(user.IsActive);
        Assert.NotEqual(before, user.SecurityStamp);

        user.Activate(Now);
        Assert.True(user.IsActive);
    }

    [Fact]
    public void Failed_attempts_lock_the_account_at_the_threshold_and_reset_the_counter()
    {
        var user = NewUser();
        var duration = TimeSpan.FromMinutes(15);

        Assert.False(user.RegisterFailedPassword(3, duration, Now));
        Assert.False(user.RegisterFailedPassword(3, duration, Now));
        Assert.True(user.RegisterFailedPassword(3, duration, Now));

        Assert.True(user.IsLockedOut(Now.AddMinutes(14)));
        Assert.False(user.IsLockedOut(Now.AddMinutes(16)));
        Assert.Equal(0, user.FailedPasswordAttempts);
    }

    [Fact]
    public void INV4_a_recovery_code_can_only_be_used_once()
    {
        var code = RecoveryCode.Create(Guid.NewGuid(), "hash", Now);
        code.MarkUsed(Now);

        Assert.Throws<BusinessRuleException>(() => code.MarkUsed(Now.AddMinutes(1)));
        Assert.Equal(Now, code.UsedAt);
    }

    [Fact]
    public void INV6_a_revoked_refresh_token_keeps_its_original_revocation()
    {
        var token = RefreshToken.Create(Guid.NewGuid(), "hash", Guid.NewGuid(), Now, Now.AddDays(7), null);
        token.Revoke(AuthApi.Domain.Enums.RevokedReason.Rotated, Now, null, "next");

        token.Revoke(AuthApi.Domain.Enums.RevokedReason.Logout, Now.AddHours(1), null);

        Assert.Equal(AuthApi.Domain.Enums.RevokedReason.Rotated, token.RevokedReason);
        Assert.Equal(Now, token.RevokedAt);
    }
}
