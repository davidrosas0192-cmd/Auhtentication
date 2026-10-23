using AuthApi.Application.Common;
using AuthApi.Application.Options;
using AuthApi.Application.Security;
using AuthApi.Domain.Constants;
using AuthApi.Infrastructure.Security;
using Microsoft.Extensions.Options;

namespace AuthApi.UnitTests;

public sealed class PasswordPolicyTests
{
    private readonly PasswordPolicy _policy = new(Microsoft.Extensions.Options.Options.Create(new PasswordPolicyOptions()));

    [Theory]
    [InlineData("Str0ng!Passw0rd", true)]
    [InlineData("short1!A", false)]
    [InlineData("alllowercase1!", false)]
    [InlineData("ALLUPPERCASE1!", false)]
    [InlineData("NoDigitsHere!!", false)]
    [InlineData("NoSpecial1234Ab", false)]
    public void Validates_against_the_configured_policy(string password, bool valid) =>
        Assert.Equal(valid, _policy.Validate(password).Count == 0);

    [Fact]
    public void EnsureValid_throws_a_validation_error_naming_the_field()
    {
        var ex = Assert.Throws<AppException>(() => _policy.EnsureValid("weak"));

        Assert.Equal(ErrorKind.Validation, ex.Kind);
        Assert.True(ex.Errors!.ContainsKey("newPassword"));
    }

    [Fact]
    public void Generated_passwords_always_satisfy_the_policy()
    {
        for (var i = 0; i < 50; i++)
            Assert.Empty(_policy.Validate(_policy.Generate()));
    }
}

public sealed class RoleCatalogTests
{
    private readonly RoleCatalog _catalog = RoleCatalog.CreateDefault();

    [Fact]
    public void Administrator_manages_everyone_and_assigns_roles()
    {
        Assert.True(_catalog.HasCapability(Roles.Administrator, RoleCapability.AssignRoles));
        Assert.True(_catalog.CanManageTarget(Roles.Administrator, Roles.Administrator));
        Assert.True(_catalog.CanManageTarget(Roles.Administrator, Roles.UserAdmin));
    }

    [Fact]
    public void INV9_user_admin_manages_only_plain_users_and_never_assigns_roles()
    {
        Assert.False(_catalog.HasCapability(Roles.UserAdmin, RoleCapability.AssignRoles));
        Assert.True(_catalog.CanManageTarget(Roles.UserAdmin, Roles.User));
        Assert.False(_catalog.CanManageTarget(Roles.UserAdmin, Roles.UserAdmin));
        Assert.False(_catalog.CanManageTarget(Roles.UserAdmin, Roles.Administrator));
    }

    [Fact]
    public void Plain_users_and_unknown_roles_manage_nobody()
    {
        Assert.False(_catalog.CanManageTarget(Roles.User, Roles.User));
        Assert.False(_catalog.CanManageTarget("Ghost", Roles.User));
        Assert.False(_catalog.IsKnownRole("Ghost"));
    }

    [Fact]
    public void New_roles_only_need_a_definition()
    {
        var catalog = new RoleCatalog(
        [
            new RoleDefinition("Auditor", new HashSet<RoleCapability> { RoleCapability.ManageUsers }, new HashSet<string> { "Guest" }),
            new RoleDefinition("Guest", new HashSet<RoleCapability>())
        ], "Guest");

        Assert.True(catalog.CanManageTarget("Auditor", "Guest"));
        Assert.Equal(["Auditor"], catalog.RolesWith(RoleCapability.ManageUsers));
    }
}

public sealed class Argon2PasswordHasherTests
{
    private readonly Argon2PasswordHasher _hasher = new(Microsoft.Extensions.Options.Options.Create(
        new Argon2Options { MemorySizeKb = 64, Iterations = 1, DegreeOfParallelism = 1 }));

    [Fact]
    public void Hash_uses_argon2id_with_a_random_salt_and_verifies()
    {
        var first = _hasher.Hash("Str0ng!Passw0rd");
        var second = _hasher.Hash("Str0ng!Passw0rd");

        Assert.StartsWith("$argon2id$v=19$m=64,t=1,p=1$", first);
        Assert.NotEqual(first, second);
        Assert.True(_hasher.Verify("Str0ng!Passw0rd", first));
        Assert.False(_hasher.Verify("str0ng!passw0rd", first));
    }

    [Fact]
    public void Verify_never_succeeds_for_missing_or_malformed_hashes()
    {
        Assert.False(_hasher.Verify("anything", null));
        Assert.False(_hasher.Verify("anything", "not-a-hash"));
        Assert.False(_hasher.Verify("anything", "$argon2id$v=19$m=x,t=1,p=1$AAAA$AAAA"));
    }
}

public sealed class HashingTests
{
    [Fact]
    public void Code_hashes_are_salted_per_entity()
    {
        var a = Hashing.HashCode(Guid.NewGuid(), "12345678");
        var b = Hashing.HashCode(Guid.NewGuid(), "12345678");

        Assert.NotEqual(a, b);
        Assert.Equal(44, a.Length);
    }

    [Fact]
    public void Secrets_have_the_requested_shape()
    {
        var digits = SecretGenerator.Digits(8);
        Assert.Matches(@"^\d{8}$", digits);
        Assert.DoesNotContain('+', SecretGenerator.OpaqueToken(64));
    }
}
