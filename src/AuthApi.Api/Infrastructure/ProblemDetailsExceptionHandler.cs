using AuthApi.Application.Common;
using AuthApi.Domain.Exceptions;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace AuthApi.Api.Infrastructure;

/// <summary>Traduce excepciones a <c>ProblemDetails</c> sin exponer stack traces ni detalles internos.</summary>
internal sealed class ProblemDetailsExceptionHandler(ILogger<ProblemDetailsExceptionHandler> logger) : IExceptionHandler
{
    public async ValueTask<bool> TryHandleAsync(HttpContext httpContext, Exception exception, CancellationToken ct)
    {
        ProblemDetails problem;
        switch (exception)
        {
            case AppException app:
                problem = Build(app.Kind, app.Message, app.Errors);
                break;
            case BusinessRuleException rule:
                problem = Build(ErrorKind.Conflict, rule.Message, null);
                break;
            case OperationCanceledException when httpContext.RequestAborted.IsCancellationRequested:
                return true;
            default:
                logger.LogError(exception, "Excepción no controlada en {Method} {Path}", httpContext.Request.Method, httpContext.Request.Path);
                problem = new ProblemDetails { Status = StatusCodes.Status500InternalServerError, Title = "Error interno del servidor." };
                break;
        }

        problem.Instance = httpContext.Request.Path;
        problem.Extensions["traceId"] = httpContext.TraceIdentifier;
        httpContext.Response.StatusCode = problem.Status!.Value;
        await httpContext.Response.WriteAsJsonAsync(problem, (System.Text.Json.JsonSerializerOptions?)null, "application/problem+json", ct);
        return true;
    }

    public static ProblemDetails Build(ErrorKind kind, string detail, IDictionary<string, string[]>? errors)
    {
        var (status, title) = kind switch
        {
            ErrorKind.Validation => (StatusCodes.Status400BadRequest, "Solicitud inválida."),
            ErrorKind.Unauthorized => (StatusCodes.Status401Unauthorized, "No autenticado."),
            ErrorKind.Forbidden => (StatusCodes.Status403Forbidden, "Acceso denegado."),
            ErrorKind.NotFound => (StatusCodes.Status404NotFound, "No encontrado."),
            ErrorKind.Conflict => (StatusCodes.Status409Conflict, "Conflicto."),
            ErrorKind.Locked => (StatusCodes.Status423Locked, "Recurso bloqueado."),
            ErrorKind.TooManyRequests => (StatusCodes.Status429TooManyRequests, "Demasiadas solicitudes."),
            ErrorKind.NotImplemented => (StatusCodes.Status501NotImplemented, "No implementado."),
            ErrorKind.ServiceUnavailable => (StatusCodes.Status503ServiceUnavailable, "Servicio no disponible."),
            _ => (StatusCodes.Status500InternalServerError, "Error interno del servidor.")
        };

        if (errors is { Count: > 0 })
            return new ValidationProblemDetails(errors) { Status = status, Title = title, Detail = detail };
        return new ProblemDetails { Status = status, Title = title, Detail = detail };
    }
}
