namespace AuthApi.Application.Common;

public enum ErrorKind
{
    Validation,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    Locked,
    TooManyRequests,
    ServiceUnavailable,
    NotImplemented
}

/// <summary>Error esperado de la aplicación; la capa Api lo traduce a <c>ProblemDetails</c>.</summary>
public sealed class AppException : Exception
{
    public AppException(ErrorKind kind, string message, IDictionary<string, string[]>? errors = null) : base(message)
    {
        Kind = kind;
        Errors = errors;
    }

    public ErrorKind Kind { get; }
    public IDictionary<string, string[]>? Errors { get; }

    public static AppException Unauthorized(string message = "Credenciales inválidas.") => new(ErrorKind.Unauthorized, message);
    public static AppException Forbidden(string message = "No tiene permisos para realizar esta operación.") => new(ErrorKind.Forbidden, message);
    public static AppException NotFound(string message = "Recurso no encontrado.") => new(ErrorKind.NotFound, message);
    public static AppException Conflict(string message) => new(ErrorKind.Conflict, message);
    public static AppException Locked(string message = "La cuenta está bloqueada temporalmente.") => new(ErrorKind.Locked, message);
    public static AppException TooManyRequests(string message) => new(ErrorKind.TooManyRequests, message);
    public static AppException ServiceUnavailable(string message) => new(ErrorKind.ServiceUnavailable, message);
    public static AppException NotImplemented(string message) => new(ErrorKind.NotImplemented, message);

    public static AppException Validation(string message, IDictionary<string, string[]>? errors = null) => new(ErrorKind.Validation, message, errors);

    public static AppException Validation(string field, params string[] messages) =>
        new(ErrorKind.Validation, "Uno o más campos no son válidos.", new Dictionary<string, string[]> { [field] = messages });
}
