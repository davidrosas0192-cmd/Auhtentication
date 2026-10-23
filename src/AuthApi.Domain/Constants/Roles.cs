namespace AuthApi.Domain.Constants;

/// <summary>Nombres de rol conocidos. Las decisiones de autorización NO se toman por nombre: usar <c>RoleCatalog</c>.</summary>
public static class Roles
{
    public const string Administrator = "Administrator";
    public const string UserAdmin = "UserAdmin";
    public const string User = "User";
}
