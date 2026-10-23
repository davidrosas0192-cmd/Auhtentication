using AuthApi.Application.Common;

namespace AuthApi.Application.Abstractions;

public static class CurrentRequestExtensions
{
    public static Guid RequireUserId(this ICurrentRequest request) =>
        request.UserId ?? throw AppException.Unauthorized("Autenticación requerida.");

    public static string RequireRole(this ICurrentRequest request) =>
        request.Role ?? throw AppException.Unauthorized("Autenticación requerida.");
}
