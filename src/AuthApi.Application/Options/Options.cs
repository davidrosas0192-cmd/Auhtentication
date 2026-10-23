using System.ComponentModel.DataAnnotations;

namespace AuthApi.Application.Options;

public sealed class JwtOptions
{
    public const string SectionName = "Jwt";

    [Required] public string Algorithm { get; set; } = "HS256";

    [Required, MinLength(32, ErrorMessage = "Jwt:SigningKey debe tener al menos 32 caracteres.")]
    public string SigningKey { get; set; } = string.Empty;

    [Required] public string Issuer { get; set; } = string.Empty;
    [Required] public string Audience { get; set; } = string.Empty;

    [Range(1, 1440)] public int AccessTokenExpirationMinutes { get; set; } = 15;
    [Range(1, 1440)] public int PurposeTokenExpirationMinutes { get; set; } = 10;
    [Range(1, 365)] public int RefreshTokenExpirationDays { get; set; } = 7;

    [Required] public string RefreshTokenCookieName { get; set; } = "rt";
    public bool RefreshTokenCookieSecure { get; set; } = true;
    [Required] public string RefreshTokenCookieSameSite { get; set; } = "Strict";

    // La spec §10 propone "/api/auth/refresh", pero entonces el navegador no enviaría la cookie a /api/auth/logout.
    [Required] public string RefreshTokenCookiePath { get; set; } = "/api/auth";

    /// <summary>Vigencia del caché en memoria del SecurityStamp (spec §9.1, ~60 s).</summary>
    [Range(0, 3600)] public int SecurityStampCacheSeconds { get; set; } = 60;

    [Range(16, 128)] public int RefreshTokenBytes { get; set; } = 64;

    [Range(0, 300)] public int ClockSkewSeconds { get; set; } = 30;
}

public sealed class PasswordPolicyOptions
{
    public const string SectionName = "PasswordPolicy";

    [Range(8, 128)] public int MinLength { get; set; } = 10;
    [Range(8, 1024)] public int MaxLength { get; set; } = 128;
    public bool RequireUppercase { get; set; } = true;
    public bool RequireLowercase { get; set; } = true;
    public bool RequireDigit { get; set; } = true;
    public bool RequireSpecialChar { get; set; } = true;
}

public sealed class Argon2Options
{
    public const string SectionName = "Argon2";

    [Range(8, 1_048_576)] public int MemorySizeKb { get; set; } = 19456;
    [Range(1, 20)] public int Iterations { get; set; } = 2;
    [Range(1, 16)] public int DegreeOfParallelism { get; set; } = 1;
    [Range(16, 64)] public int SaltSize { get; set; } = 16;
    [Range(16, 128)] public int HashSize { get; set; } = 32;
}

public sealed class MfaOptions
{
    public const string SectionName = "Mfa";

    [Range(4, 10)] public int OtpLength { get; set; } = 6;
    [Range(1, 60)] public int OtpExpirationMinutes { get; set; } = 5;
    [Range(0, 3600)] public int ResendCooldownSeconds { get; set; } = 30;
    [Range(1, 20)] public int RecoveryCodeCount { get; set; } = 8;
    [Range(6, 16)] public int RecoveryCodeLength { get; set; } = 8;
    [Range(1, 60)] public int Fido2ChallengeExpirationMinutes { get; set; } = 5;
}

public sealed class LockoutOptions
{
    public const string SectionName = "Lockout";

    [Range(1, 100)] public int PasswordMaxAttempts { get; set; } = 5;
    [Range(1, 100)] public int MfaOtpMaxAttempts { get; set; } = 10;
    [Range(1, 100)] public int Fido2MaxAttempts { get; set; } = 10;
    [Range(1, 1440)] public int LockoutDurationMinutes { get; set; } = 15;

    public TimeSpan LockoutDuration => TimeSpan.FromMinutes(LockoutDurationMinutes);
}

public sealed class NotificationsOptions
{
    public const string SectionName = "Notifications";

    public EmailOptions Email { get; set; } = new();
    public SmsOptions Sms { get; set; } = new();
}

public sealed class EmailOptions
{
    /// <summary>SmtpFake (MailHog/Papercut, sin auth) | Smtp | Log (solo desarrollo).</summary>
    public string Provider { get; set; } = "SmtpFake";
    public string Host { get; set; } = "localhost";
    public int Port { get; set; } = 1025;
    public string From { get; set; } = "no-reply@auth.local";
    public string? Username { get; set; }
    public string? Password { get; set; }
    public bool UseStartTls { get; set; }
}

public sealed class SmsOptions
{
    /// <summary>Twilio | Log (solo desarrollo).</summary>
    public string Provider { get; set; } = "Twilio";
    public string AccountSid { get; set; } = string.Empty;
    public string AuthToken { get; set; } = string.Empty;
    public string FromNumber { get; set; } = string.Empty;
}

public sealed class PasswordResetOptions
{
    public const string SectionName = "PasswordReset";

    /// <summary>Plantilla del enlace enviado por email; <c>{token}</c> se reemplaza por el token.</summary>
    [Required] public string ResetUrlTemplate { get; set; } = "https://localhost/reset-password?token={token}";
}

public sealed class SsoOptions
{
    public const string SectionName = "Sso";

    public bool Enabled { get; set; }
    public ComponentSpaceOptions ComponentSpace { get; set; } = new();
}

public sealed class ComponentSpaceOptions
{
    public string LicenseKey { get; set; } = string.Empty;
    public string IdentityProviderMetadataUrl { get; set; } = string.Empty;
    public string ServiceProviderEntityId { get; set; } = string.Empty;
}

public sealed class PasskeysOptions
{
    public const string SectionName = "Passkeys";

    public string RelyingPartyId { get; set; } = "localhost";
    public string RelyingPartyName { get; set; } = "Auth API";
    public string[] Origins { get; set; } = [];
}

public sealed class InitialAdminOptions
{
    public const string SectionName = "InitialAdmin";
    public const string DefaultPassword = "admin";

    public string Username { get; set; } = "admin";
    public string Email { get; set; } = "admin@localhost";
    public string Password { get; set; } = DefaultPassword;
}
