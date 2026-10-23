using AuthApi.Api.Infrastructure;
using AuthApi.Domain.Constants;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AuthApi.Api.Controllers;

/// <summary>
/// Endpoints dummy para validar JWT y roles de forma aislada. Cada uno declara la policy de access token junto al rol:
/// <c>[Authorize(Roles=...)]</c> por sí solo NO aplica la policy por defecto y aceptaría tokens de propósito.
/// </summary>
[Route("api/test")]
public sealed class TestController : ApiControllerBase
{
    [HttpGet("admin-only")]
    [Authorize(Policy = Policies.Access, Roles = Roles.Administrator)]
    public IActionResult AdminOnly() => Ok(new { message = "Acceso concedido", requiredRole = Roles.Administrator });

    [HttpGet("user-admin-only")]
    [Authorize(Policy = Policies.Access, Roles = Roles.UserAdmin)]
    public IActionResult UserAdminOnly() => Ok(new { message = "Acceso concedido", requiredRole = Roles.UserAdmin });

    [HttpGet("user-only")]
    [Authorize(Policy = Policies.Access, Roles = Roles.User)]
    public IActionResult UserOnly() => Ok(new { message = "Acceso concedido", requiredRole = Roles.User });
}
