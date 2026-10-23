using AuthApi.Application.Abstractions;
using AuthApi.Application.Auth;
using AuthApi.Application.Common;
using AuthApi.Application.Security;
using AuthApi.Domain.Entities;
using AuthApi.Domain.Enums;

namespace AuthApi.Application.Users;

public interface IUserService
{
    Task<CreateUserResponse> CreateAsync(CreateUserRequest request, CancellationToken ct = default);
    Task<PagedResult<UserDto>> ListAsync(ListUsersQuery query, CancellationToken ct = default);
    Task<UserDto> GetAsync(Guid id, CancellationToken ct = default);
    Task<UserDto> UpdateAsync(Guid id, UpdateUserRequest request, CancellationToken ct = default);
    Task DeactivateAsync(Guid id, CancellationToken ct = default);
    Task<UserDto> ActivateAsync(Guid id, CancellationToken ct = default);
    Task RevokeSessionsAsync(Guid id, CancellationToken ct = default);
}

public sealed class UserService(
    IUserRepository users,
    IRoleCatalog roles,
    IPasswordHasher hasher,
    PasswordPolicy passwordPolicy,
    ISessionService sessions,
    IAuditService audit,
    IUnitOfWork uow,
    ICurrentRequest request,
    TimeProvider clock) : IUserService
{
    private const int MaxPageSize = 100;

    private DateTime Now => clock.GetUtcNow().UtcDateTime;

    public async Task<CreateUserResponse> CreateAsync(CreateUserRequest create, CancellationToken ct = default)
    {
        var actorRole = RequireManager();

        // INV-9: quien no puede asignar roles siempre crea usuarios con el rol por defecto.
        var role = roles.HasCapability(actorRole, RoleCapability.AssignRoles)
            ? create.Role ?? roles.DefaultRole
            : roles.DefaultRole;
        if (!roles.IsKnownRole(role))
            throw AppException.Validation("role", $"Rol desconocido: '{role}'.");
        if (!roles.CanManageTarget(actorRole, role))
            throw AppException.Forbidden();

        await EnsureUniqueAsync(create.Username, create.Email, null, ct);

        string? generated = null;
        var password = create.Password;
        if (string.IsNullOrEmpty(password))
            password = generated = passwordPolicy.Generate();
        else
            passwordPolicy.EnsureValid(password, "password");

        var user = User.Create(create.Username, create.Email, hasher.Hash(password), role,
            new UserProfile(create.FirstName, create.LastName, create.AddressLine1, create.AddressLine2, create.City, create.State, create.ZipCode, create.Country),
            temporaryPassword: true, Now);

        users.Add(user);
        audit.Write(AuditAction.UserCreated, request.UserId, nameof(User), user.Id.ToString(), new { user.Username, user.Role });
        await uow.SaveChangesAsync(ct);
        return new CreateUserResponse(UserDto.From(user), generated);
    }

    public async Task<PagedResult<UserDto>> ListAsync(ListUsersQuery query, CancellationToken ct = default)
    {
        var actorRole = RequireManager();
        var page = Math.Max(query.Page, 1);
        var pageSize = Math.Clamp(query.PageSize, 1, MaxPageSize);

        var (items, total) = await users.ListAsync(
            new UserListFilter(page, pageSize, query.Search?.Trim(), query.IncludeInactive, roles.ManageableRoles(actorRole)), ct);
        return new PagedResult<UserDto>(items.Select(UserDto.From).ToArray(), page, pageSize, total);
    }

    public async Task<UserDto> GetAsync(Guid id, CancellationToken ct = default)
    {
        var actorRole = RequireManager();
        return UserDto.From(await LoadManageableAsync(id, actorRole, ct));
    }

    public async Task<UserDto> UpdateAsync(Guid id, UpdateUserRequest update, CancellationToken ct = default)
    {
        var actorRole = RequireManager();
        var user = await LoadManageableAsync(id, actorRole, ct);
        var now = Now;

        if (update.Role is not null && update.Role != user.Role)
        {
            // INV-9: UserAdmin nunca escribe el campo Role.
            if (!roles.HasCapability(actorRole, RoleCapability.AssignRoles))
                throw AppException.Forbidden("No tiene permisos para asignar o modificar roles.");
            if (!roles.IsKnownRole(update.Role))
                throw AppException.Validation("role", $"Rol desconocido: '{update.Role}'.");
            if (user.Id == request.UserId)
                throw AppException.Conflict("No puede modificar su propio rol.");

            var previous = user.Role;
            user.ChangeRole(update.Role, now);
            audit.Write(AuditAction.RoleChanged, request.UserId, nameof(User), user.Id.ToString(), new { from = previous, to = update.Role });
        }

        if (!string.Equals(user.Email, update.Email.Trim(), StringComparison.OrdinalIgnoreCase))
            await EnsureUniqueAsync(null, update.Email, user.Id, ct);

        user.UpdateProfile(update.Email,
            new UserProfile(update.FirstName, update.LastName, update.AddressLine1, update.AddressLine2, update.City, update.State, update.ZipCode, update.Country),
            now);

        if (update.IsSsoEnabled is { } sso)
        {
            if (sso) user.EnableSso(now);
            else user.DisableSso(now);
        }

        audit.Write(AuditAction.UserUpdated, request.UserId, nameof(User), user.Id.ToString());
        await uow.SaveChangesAsync(ct);
        return UserDto.From(user);
    }

    public async Task DeactivateAsync(Guid id, CancellationToken ct = default)
    {
        var actorRole = RequireManager();
        var user = await LoadManageableAsync(id, actorRole, ct);
        if (user.Id == request.UserId)
            throw AppException.Conflict("No puede desactivar su propia cuenta.");

        user.Deactivate(Now);
        await sessions.RevokeAllAsync(user.Id, RevokedReason.UserDeactivated, ct);
        audit.Write(AuditAction.UserDeactivated, request.UserId, nameof(User), user.Id.ToString());
        await uow.SaveChangesAsync(ct);
    }

    public async Task<UserDto> ActivateAsync(Guid id, CancellationToken ct = default)
    {
        var actorRole = RequireManager();
        var user = await LoadManageableAsync(id, actorRole, ct);

        user.Activate(Now);
        audit.Write(AuditAction.UserActivated, request.UserId, nameof(User), user.Id.ToString());
        await uow.SaveChangesAsync(ct);
        return UserDto.From(user);
    }

    public async Task RevokeSessionsAsync(Guid id, CancellationToken ct = default)
    {
        var actorRole = RequireManager();
        var user = await LoadManageableAsync(id, actorRole, ct);

        // Rotar el stamp invalida también los access tokens vigentes, no solo los refresh.
        user.RotateSecurityStamp();
        await sessions.RevokeAllAsync(user.Id, RevokedReason.AdminRevoked, ct);
        await uow.SaveChangesAsync(ct);
    }

    private string RequireManager()
    {
        var role = request.RequireRole();
        if (!roles.HasCapability(role, RoleCapability.ManageUsers))
            throw AppException.Forbidden();
        return role;
    }

    private async Task<User> LoadManageableAsync(Guid id, string actorRole, CancellationToken ct)
    {
        var user = await users.GetByIdAsync(id, ct) ?? throw AppException.NotFound("Usuario no encontrado.");
        if (!roles.CanManageTarget(actorRole, user.Role))
            throw AppException.Forbidden();
        return user;
    }

    private async Task EnsureUniqueAsync(string? username, string email, Guid? excludeId, CancellationToken ct)
    {
        if (username is not null && await users.UsernameExistsAsync(username.Trim(), excludeId, ct))
            throw AppException.Conflict("El username ya está en uso.");
        if (await users.EmailExistsAsync(email.Trim(), excludeId, ct))
            throw AppException.Conflict("El email ya está en uso.");
    }
}
