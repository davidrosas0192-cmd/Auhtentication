using System.Net;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;
using AuthApi.IntegrationTests.Support;
using Microsoft.EntityFrameworkCore;

namespace AuthApi.IntegrationTests;

/// <summary>
/// Una ceremonia WebAuthn completa exige un autenticador; aquí se verifica el cableado con FIDO2NetLib
/// (opciones, persistencia del challenge, rechazo de respuestas inválidas) y las reglas de negocio alrededor.
/// </summary>
public sealed class PasskeyTests : IClassFixture<AuthApiFactory>
{
    private const string CredentialId = "AQIDBAUGBwgJCgsMDQ4PEA";

    private readonly AuthApiFactory _factory;
    private readonly ApiClient _api;

    public PasskeyTests(AuthApiFactory factory)
    {
        _factory = factory;
        _api = new ApiClient(factory.CreateClient());
    }

    private async Task<string> EnrollmentTokenAsync(string username)
    {
        var access = await _api.AccessTokenAsync(username);
        await _api.PostAsync("/api/mfa/channels/email/setup/start", new { }, access);
        var complete = await _api.PostAsync("/api/mfa/channels/email/setup/complete",
            new { code = _factory.Notifier.LastOtpFor($"{username}@example.com") }, access);
        return complete.Str("enrollmentToken")!;
    }

    [Fact]
    public async Task Registration_options_are_issued_and_the_challenge_is_stored_server_side()
    {
        var userId = await _factory.SeedUserAsync("pk.register");
        var token = await EnrollmentTokenAsync("pk.register");

        var options = await _api.PostAsync("/api/passkeys/register/options", new { }, token);

        Assert.Equal(HttpStatusCode.OK, options.Status);
        Assert.False(string.IsNullOrEmpty(options.Str("challenge")));
        Assert.Equal("localhost", options.Json.GetProperty("rp").GetProperty("id").GetString());
        Assert.Equal("pk.register", options.Json.GetProperty("user").GetProperty("name").GetString());

        var tx = await _factory.WithDbAsync(db => db.Fido2Transactions.SingleAsync(t => t.UserId == userId));
        Assert.Equal(Fido2TransactionType.Registration, tx.Type);
        Assert.True(tx.ExpiresAt > _factory.Clock.GetUtcNow().UtcDateTime);
    }

    [Fact]
    public async Task Invalid_attestation_is_rejected_and_the_challenge_cannot_be_retried()
    {
        var userId = await _factory.SeedUserAsync("pk.badattestation");
        var token = await EnrollmentTokenAsync("pk.badattestation");
        await _api.PostAsync("/api/passkeys/register/options", new { }, token);

        var verify = await _api.PostAsync("/api/passkeys/register/verify",
            new { deviceName = "Laptop", attestationResponse = new { id = "abc", rawId = "abc", type = "public-key" } }, token);
        Assert.Equal(HttpStatusCode.BadRequest, verify.Status);

        var retry = await _api.PostAsync("/api/passkeys/register/verify",
            new { deviceName = "Laptop", attestationResponse = new { id = "abc", rawId = "abc", type = "public-key" } }, token);
        Assert.Equal(HttpStatusCode.BadRequest, retry.Status);
        Assert.Empty(await _factory.WithDbAsync(db => db.Passkeys.Where(p => p.UserId == userId).ToListAsync()));
    }

    [Fact]
    public async Task Fido2_login_options_require_an_active_passkey_and_a_password_validated_session()
    {
        var userId = await _factory.SeedUserAsync("pk.login");
        await _factory.SeedMfaAsync(userId, (MfaChannelType.Email, "pk.login@example.com", null));
        var mfaToken = (await _api.LoginAsync("pk.login")).Str("mfaLoginToken")!;

        Assert.Equal(HttpStatusCode.Conflict, (await _api.PostAsync("/api/auth/mfa/fido2/options", new { }, mfaToken)).Status);

        await _factory.WithDbAsync(async db =>
        {
            db.Passkeys.Add(UserPasskey.Create(userId, "Key", CredentialId, Convert.ToBase64String(new byte[32]), 0, _factory.Clock.GetUtcNow().UtcDateTime));
            await db.SaveChangesAsync();
        });

        var options = await _api.PostAsync("/api/auth/mfa/fido2/options", new { }, mfaToken);
        Assert.Equal(HttpStatusCode.OK, options.Status);
        Assert.Equal(CredentialId, options.Json.GetProperty("allowCredentials")[0].GetProperty("id").GetString());

        var mfaOptions = await _api.GetAsync("/api/auth/mfa/options", mfaToken);
        Assert.True(mfaOptions.Json.GetProperty("hasFido2").GetBoolean());

        // INV-7: sin un mfaLoginToken (es decir, sin password previo) no hay forma de llegar a FIDO2.
        Assert.Equal(HttpStatusCode.Unauthorized, (await _api.PostAsync("/api/auth/mfa/fido2/options", new { })).Status);

        var forged = await _api.PostAsync("/api/auth/mfa/fido2/verify", new { assertionResponse = new { id = "x", rawId = CredentialId } }, mfaToken);
        Assert.Equal(HttpStatusCode.Unauthorized, forged.Status);
        Assert.False(forged.Has("accessToken"));
    }

    [Fact]
    public async Task Last_mfa_factor_cannot_be_deleted_but_other_passkeys_can()
    {
        var userId = await _factory.SeedUserAsync("pk.delete");
        var access = await _api.AccessTokenAsync("pk.delete");

        // Se habilita MFA después del login para disponer de un access token sin pasar por el segundo factor.
        var now = _factory.Clock.GetUtcNow().UtcDateTime;
        Guid onlyKey = default, secondKey = default;
        await _factory.WithDbAsync(async db =>
        {
            var first = UserPasskey.Create(userId, "Key 1", "cred-a", "pk", 0, now);
            var second = UserPasskey.Create(userId, "Key 2", "cred-b", "pk", 0, now);
            db.Passkeys.AddRange(first, second);
            (await db.Users.SingleAsync(u => u.Id == userId)).EnableMfa(2, now);
            await db.SaveChangesAsync();
            (onlyKey, secondKey) = (first.Id, second.Id);
        });

        var list = await _api.GetAsync("/api/passkeys", access);
        Assert.Equal(2, list.Json.GetArrayLength());

        Assert.Equal(HttpStatusCode.NoContent, (await _api.DeleteAsync($"/api/passkeys/{secondKey}", access)).Status);
        Assert.Equal(HttpStatusCode.Conflict, (await _api.DeleteAsync($"/api/passkeys/{onlyKey}", access)).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await _api.DeleteAsync($"/api/passkeys/{Guid.NewGuid()}", access)).Status);
    }
}
