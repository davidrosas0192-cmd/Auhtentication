using AuthApi.Domain.Constants;

namespace AuthApi.Application.Security;

public enum RoleCapability
{
    ManageUsers,
    AssignRoles,
    Admin
}

/// <param name="ManageableRoles">Roles que puede gestionar; <c>null</c> = todos.</param>
public sealed record RoleDefinition(
    string Name,
    IReadOnlySet<RoleCapability> Capabilities,
    IReadOnlySet<string>? ManageableRoles = null);

/// <summary>
/// Fuente única de verdad sobre qué puede hacer cada rol. La lógica de negocio y las policies
/// consultan capacidades, nunca nombres de rol (SDD §3): un rol nuevo solo requiere registrar una definición.
/// </summary>
public interface IRoleCatalog
{
    string DefaultRole { get; }
    bool IsKnownRole(string role);
    bool HasCapability(string role, RoleCapability capability);
    bool CanManageTarget(string actorRole, string targetRole);
    IReadOnlyCollection<string> RolesWith(RoleCapability capability);

    /// <summary>Roles gestionables por el actor; <c>null</c> significa sin restricción.</summary>
    IReadOnlyCollection<string>? ManageableRoles(string actorRole);
}

public sealed class RoleCatalog : IRoleCatalog
{
    private readonly Dictionary<string, RoleDefinition> _roles;

    public RoleCatalog(IEnumerable<RoleDefinition> definitions, string defaultRole)
    {
        _roles = definitions.ToDictionary(d => d.Name, StringComparer.Ordinal);
        if (!_roles.ContainsKey(defaultRole))
            throw new ArgumentException("El rol por defecto debe estar registrado.", nameof(defaultRole));
        DefaultRole = defaultRole;
    }

    public string DefaultRole { get; }

    public static RoleCatalog CreateDefault() => new(
    [
        new RoleDefinition(
            Roles.Administrator,
            new HashSet<RoleCapability> { RoleCapability.ManageUsers, RoleCapability.AssignRoles, RoleCapability.Admin }),
        new RoleDefinition(
            Roles.UserAdmin,
            new HashSet<RoleCapability> { RoleCapability.ManageUsers },
            new HashSet<string> { Roles.User }),
        new RoleDefinition(Roles.User, new HashSet<RoleCapability>())
    ], Roles.User);

    public bool IsKnownRole(string role) => _roles.ContainsKey(role);

    public bool HasCapability(string role, RoleCapability capability) =>
        _roles.TryGetValue(role, out var d) && d.Capabilities.Contains(capability);

    public bool CanManageTarget(string actorRole, string targetRole)
    {
        if (!HasCapability(actorRole, RoleCapability.ManageUsers)) return false;
        var manageable = _roles[actorRole].ManageableRoles;
        return manageable is null || manageable.Contains(targetRole);
    }

    public IReadOnlyCollection<string> RolesWith(RoleCapability capability) =>
        _roles.Values.Where(d => d.Capabilities.Contains(capability)).Select(d => d.Name).ToArray();

    public IReadOnlyCollection<string>? ManageableRoles(string actorRole) =>
        _roles.TryGetValue(actorRole, out var d) ? d.ManageableRoles : [];
}
