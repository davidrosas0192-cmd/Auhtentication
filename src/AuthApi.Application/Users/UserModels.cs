using AuthApi.Domain.Entities;

namespace AuthApi.Application.Users;

public sealed record UserDto(
    Guid Id,
    string Username,
    string Email,
    string FirstName,
    string LastName,
    string? AddressLine1,
    string? AddressLine2,
    string? City,
    string? State,
    string? ZipCode,
    string? Country,
    string Role,
    bool IsMfaEnabled,
    bool IsSsoEnabled,
    bool IsActive,
    bool TemporaryPassword,
    DateTime CreatedAt,
    DateTime UpdatedAt)
{
    public static UserDto From(User u) => new(
        u.Id, u.Username, u.Email, u.FirstName, u.LastName, u.AddressLine1, u.AddressLine2, u.City, u.State,
        u.ZipCode, u.Country, u.Role, u.IsMfaEnabled, u.IsSsoEnabled, u.IsActive, u.TemporaryPassword, u.CreatedAt, u.UpdatedAt);
}

/// <param name="Password">Password inicial (temporal). Si se omite el servidor genera uno y lo devuelve una única vez.</param>
/// <param name="Role">Solo se respeta si el actor puede asignar roles; en otro caso se fuerza el rol por defecto.</param>
public sealed record CreateUserRequest(
    string Username,
    string Email,
    string FirstName,
    string LastName,
    string? Password = null,
    string? Role = null,
    string? AddressLine1 = null,
    string? AddressLine2 = null,
    string? City = null,
    string? State = null,
    string? ZipCode = null,
    string? Country = null);

/// <param name="GeneratedPassword">Presente solo si el servidor generó el password temporal.</param>
public sealed record CreateUserResponse(UserDto User, string? GeneratedPassword);

/// <param name="Role">Solo quien puede asignar roles puede modificarlo; en otro caso la petición se rechaza (INV-9).</param>
/// <param name="IsSsoEnabled">Habilita/deshabilita SSO. Es mutuamente excluyente con MFA (INV-2).</param>
public sealed record UpdateUserRequest(
    string Email,
    string FirstName,
    string LastName,
    string? AddressLine1 = null,
    string? AddressLine2 = null,
    string? City = null,
    string? State = null,
    string? ZipCode = null,
    string? Country = null,
    string? Role = null,
    bool? IsSsoEnabled = null);

public sealed record ListUsersQuery(int Page = 1, int PageSize = 20, string? Search = null, bool IncludeInactive = false);
