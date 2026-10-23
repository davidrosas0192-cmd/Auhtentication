using AuthApi.Api.Infrastructure;
using AuthApi.Application.Auth;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;

namespace AuthApi.Api.Controllers;

[ApiController]
[Produces("application/json")]
public abstract class ApiControllerBase : ControllerBase
{
    private RefreshCookieWriter Cookies => HttpContext.RequestServices.GetRequiredService<RefreshCookieWriter>();

    /// <summary>Devuelve el cuerpo y, si hay sesión, el refresh token como cookie HttpOnly (nunca en el body).</summary>
    protected OkObjectResult Respond(AuthResult result)
    {
        SetRefreshCookie(result);
        return Ok(result.Body);
    }

    protected void SetRefreshCookie(AuthResult result)
    {
        if (result.RefreshToken is not null)
            Cookies.Write(Response, result.RefreshToken);
    }

    protected string? ReadRefreshCookie() => Request.Cookies[Cookies.CookieName];

    protected void ClearRefreshCookie() => Cookies.Delete(Response);
}

[Route("api/auth")]
public sealed class AuthController(IAuthService auth) : ApiControllerBase
{
    /// <summary>Login con password. Según el estado del usuario devuelve sesión, <c>mfaLoginToken</c> o <c>passwordChangeToken</c>.</summary>
    [HttpPost("login")]
    [AllowAnonymous]
    [EnableRateLimiting(RateLimitPolicies.Login)]
    [ProducesResponseType<AuthResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status423Locked)]
    public async Task<IActionResult> Login(LoginRequest request, CancellationToken ct) =>
        Respond(await auth.LoginAsync(request, ct));

    /// <summary>Rota el refresh token (cookie <c>rt</c>) y emite un nuevo access token.</summary>
    [HttpPost("refresh")]
    [AllowAnonymous]
    [ProducesResponseType<AuthResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Refresh(CancellationToken ct) =>
        Respond(await auth.RefreshAsync(ReadRefreshCookie(), ct));

    /// <summary>Revoca el refresh token actual (cookie).</summary>
    [HttpPost("logout")]
    [AllowAnonymous]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    public async Task<IActionResult> Logout(CancellationToken ct)
    {
        await auth.LogoutAsync(ReadRefreshCookie(), ct);
        ClearRefreshCookie();
        return NoContent();
    }

    /// <summary>Revoca todas las sesiones activas del usuario autenticado.</summary>
    [HttpPost("logout-all")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    public async Task<IActionResult> LogoutAll(CancellationToken ct)
    {
        await auth.LogoutAllAsync(ct);
        ClearRefreshCookie();
        return NoContent();
    }
}

[Route("api/auth/password")]
public sealed class PasswordController(IAuthService auth) : ApiControllerBase
{
    /// <summary>Cambia el password temporal y continúa el flujo de login (MFA o sesión).</summary>
    [HttpPost("change-temporary")]
    [Authorize(Policy = Policies.PasswordChange)]
    [ProducesResponseType<AuthResponse>(StatusCodes.Status200OK)]
    public async Task<IActionResult> ChangeTemporary(ChangeTemporaryPasswordRequest request, CancellationToken ct) =>
        Respond(await auth.ChangeTemporaryPasswordAsync(request, ct));

    /// <summary>Solicita el restablecimiento. Siempre responde 200: no revela si el usuario existe.</summary>
    [HttpPost("forgot")]
    [AllowAnonymous]
    [EnableRateLimiting(RateLimitPolicies.ForgotPassword)]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<IActionResult> Forgot(ForgotPasswordRequest request, CancellationToken ct)
    {
        await auth.ForgotPasswordAsync(request, ct);
        return Ok();
    }

    /// <summary>Restablece el password con el token <c>password_reset</c> (un solo uso).</summary>
    [HttpPost("reset")]
    [AllowAnonymous]
    [EnableRateLimiting(RateLimitPolicies.ForgotPassword)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Reset(ResetPasswordRequest request, CancellationToken ct)
    {
        await auth.ResetPasswordAsync(request, ct);
        return NoContent();
    }
}
