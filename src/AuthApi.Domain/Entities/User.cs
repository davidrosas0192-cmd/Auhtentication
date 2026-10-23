using AuthApi.Domain.Exceptions;

namespace AuthApi.Domain.Entities;

public sealed record UserProfile(
    string FirstName,
    string LastName,
    string? AddressLine1,
    string? AddressLine2,
    string? City,
    string? State,
    string? ZipCode,
    string? Country);

public sealed class User
{
    private User() { }

    public Guid Id { get; private set; }
    public string Username { get; private set; } = default!;
    public string Email { get; private set; } = default!;
    public string PasswordHash { get; private set; } = default!;
    public bool TemporaryPassword { get; private set; }
    public string FirstName { get; private set; } = default!;
    public string LastName { get; private set; } = default!;
    public string? AddressLine1 { get; private set; }
    public string? AddressLine2 { get; private set; }
    public string? City { get; private set; }
    public string? State { get; private set; }
    public string? ZipCode { get; private set; }
    public string? Country { get; private set; }
    public string Role { get; private set; } = default!;
    public bool IsMfaEnabled { get; private set; }
    public bool IsSsoEnabled { get; private set; }
    public bool IsActive { get; private set; }
    public Guid SecurityStamp { get; private set; }
    public int FailedPasswordAttempts { get; private set; }
    public DateTime? PasswordLockedUntil { get; private set; }
    public DateTime CreatedAt { get; private set; }
    public DateTime UpdatedAt { get; private set; }

    public static User Create(
        string username,
        string email,
        string passwordHash,
        string role,
        UserProfile profile,
        bool temporaryPassword,
        DateTime now)
    {
        if (string.IsNullOrWhiteSpace(username)) throw new BusinessRuleException("El username es requerido.");
        if (string.IsNullOrWhiteSpace(email)) throw new BusinessRuleException("El email es requerido.");
        if (string.IsNullOrWhiteSpace(role)) throw new BusinessRuleException("El rol es requerido.");
        RequirePasswordHash(passwordHash);

        var user = new User
        {
            Id = Guid.CreateVersion7(),
            Username = username.Trim(),
            Email = email.Trim(),
            PasswordHash = passwordHash,
            TemporaryPassword = temporaryPassword,
            Role = role,
            IsActive = true,
            SecurityStamp = Guid.NewGuid(),
            CreatedAt = now,
            UpdatedAt = now
        };
        user.ApplyProfile(profile);
        return user;
    }

    public void UpdateProfile(string email, UserProfile profile, DateTime now)
    {
        if (string.IsNullOrWhiteSpace(email)) throw new BusinessRuleException("El email es requerido.");
        Email = email.Trim();
        ApplyProfile(profile);
        Touch(now);
    }

    public void ChangeRole(string role, DateTime now)
    {
        if (string.IsNullOrWhiteSpace(role)) throw new BusinessRuleException("El rol es requerido.");
        if (Role == role) return;
        Role = role;
        RotateSecurityStamp();
        Touch(now);
    }

    /// <summary>Establece un nuevo hash (INV-1) y rota el SecurityStamp.</summary>
    public void SetPassword(string passwordHash, bool temporary, DateTime now)
    {
        RequirePasswordHash(passwordHash);
        PasswordHash = passwordHash;
        TemporaryPassword = temporary;
        RotateSecurityStamp();
        Touch(now);
    }

    /// <summary>INV-2 / INV-3.</summary>
    public void EnableMfa(int verifiedFactorCount, DateTime now)
    {
        if (IsSsoEnabled)
            throw new BusinessRuleException("Un usuario no puede tener MFA y SSO habilitados simultáneamente.");
        if (verifiedFactorCount < 1)
            throw new BusinessRuleException("MFA solo puede habilitarse con al menos un factor verificado.");
        IsMfaEnabled = true;
        Touch(now);
    }

    public void DisableMfa(DateTime now)
    {
        IsMfaEnabled = false;
        Touch(now);
    }

    /// <summary>INV-2.</summary>
    public void EnableSso(DateTime now)
    {
        if (IsMfaEnabled)
            throw new BusinessRuleException("Un usuario no puede tener MFA y SSO habilitados simultáneamente.");
        IsSsoEnabled = true;
        Touch(now);
    }

    public void DisableSso(DateTime now)
    {
        IsSsoEnabled = false;
        Touch(now);
    }

    public void Deactivate(DateTime now)
    {
        IsActive = false;
        RotateSecurityStamp();
        Touch(now);
    }

    public void Activate(DateTime now)
    {
        IsActive = true;
        ClearLockout();
        Touch(now);
    }

    public void RotateSecurityStamp() => SecurityStamp = Guid.NewGuid();

    public bool IsLockedOut(DateTime now) => PasswordLockedUntil is { } until && until > now;

    /// <summary>Registra un intento fallido; devuelve true si la cuenta quedó bloqueada.</summary>
    public bool RegisterFailedPassword(int maxAttempts, TimeSpan lockoutDuration, DateTime now)
    {
        FailedPasswordAttempts++;
        UpdatedAt = now;
        if (FailedPasswordAttempts < maxAttempts) return false;

        PasswordLockedUntil = now + lockoutDuration;
        FailedPasswordAttempts = 0;
        return true;
    }

    public void ClearLockout()
    {
        FailedPasswordAttempts = 0;
        PasswordLockedUntil = null;
    }

    private void ApplyProfile(UserProfile p)
    {
        FirstName = p.FirstName.Trim();
        LastName = p.LastName.Trim();
        AddressLine1 = p.AddressLine1;
        AddressLine2 = p.AddressLine2;
        City = p.City;
        State = p.State;
        ZipCode = p.ZipCode;
        Country = p.Country;
    }

    private static void RequirePasswordHash(string hash)
    {
        if (string.IsNullOrWhiteSpace(hash))
            throw new BusinessRuleException("El usuario requiere siempre un password.");
    }

    private void Touch(DateTime now) => UpdatedAt = now;
}
