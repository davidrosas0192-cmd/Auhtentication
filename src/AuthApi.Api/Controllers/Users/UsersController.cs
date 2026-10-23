using AuthApi.Api.Infrastructure;
using AuthApi.Application.Common;
using AuthApi.Application.Users;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AuthApi.Api.Controllers;

/// <summary>Gestión de usuarios. UserAdmin solo opera sobre usuarios con rol <c>User</c> y nunca escribe <c>Role</c> (INV-9).</summary>
[Route("api/users")]
[Authorize(Policy = Policies.CanManageUsers)]
public sealed class UsersController(IUserService users) : ApiControllerBase
{
    /// <summary>Crea un usuario con password temporal (si no se envía, se genera y se devuelve una sola vez).</summary>
    [HttpPost]
    [ProducesResponseType<CreateUserResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Create(CreateUserRequest request, CancellationToken ct)
    {
        var created = await users.CreateAsync(request, ct);
        return CreatedAtAction(nameof(Get), new { id = created.User.Id }, created);
    }

    /// <summary>Lista usuarios (paginado).</summary>
    [HttpGet]
    [ProducesResponseType<PagedResult<UserDto>>(StatusCodes.Status200OK)]
    public async Task<IActionResult> List([FromQuery] ListUsersQuery query, CancellationToken ct) =>
        Ok(await users.ListAsync(query, ct));

    [HttpGet("{id:guid}")]
    [ProducesResponseType<UserDto>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Get(Guid id, CancellationToken ct) => Ok(await users.GetAsync(id, ct));

    /// <summary>Actualiza perfil, rol (solo quien puede asignar roles) y SSO (excluyente con MFA).</summary>
    [HttpPut("{id:guid}")]
    [ProducesResponseType<UserDto>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Update(Guid id, UpdateUserRequest request, CancellationToken ct) =>
        Ok(await users.UpdateAsync(id, request, ct));

    /// <summary>Baja lógica (reversible) y revocación de sus sesiones.</summary>
    [HttpDelete("{id:guid}")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    public async Task<IActionResult> Deactivate(Guid id, CancellationToken ct)
    {
        await users.DeactivateAsync(id, ct);
        return NoContent();
    }

    /// <summary>Reactiva un usuario dado de baja.</summary>
    [HttpPut("{id:guid}/activate")]
    [ProducesResponseType<UserDto>(StatusCodes.Status200OK)]
    public async Task<IActionResult> Activate(Guid id, CancellationToken ct) => Ok(await users.ActivateAsync(id, ct));

    /// <summary>Revoca todas las sesiones (refresh y access tokens) de otro usuario.</summary>
    [HttpPost("{id:guid}/revoke-sessions")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    public async Task<IActionResult> RevokeSessions(Guid id, CancellationToken ct)
    {
        await users.RevokeSessionsAsync(id, ct);
        return NoContent();
    }
}
