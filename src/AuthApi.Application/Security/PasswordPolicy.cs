using AuthApi.Application.Common;
using AuthApi.Application.Options;
using Microsoft.Extensions.Options;

namespace AuthApi.Application.Security;

public sealed class PasswordPolicy(IOptions<PasswordPolicyOptions> options)
{
    private const string Upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string Lower = "abcdefghijkmnopqrstuvwxyz";
    private const string Digits = "23456789";
    private const string Special = "!@#$%^&*-_=+?";

    private readonly PasswordPolicyOptions _o = options.Value;

    public IReadOnlyList<string> Validate(string? password)
    {
        var errors = new List<string>();
        if (string.IsNullOrEmpty(password))
        {
            errors.Add("El password es requerido.");
            return errors;
        }

        if (password.Length < _o.MinLength) errors.Add($"Debe tener al menos {_o.MinLength} caracteres.");
        if (password.Length > _o.MaxLength) errors.Add($"No puede exceder {_o.MaxLength} caracteres.");
        if (_o.RequireUppercase && !password.Any(char.IsUpper)) errors.Add("Debe contener una mayúscula.");
        if (_o.RequireLowercase && !password.Any(char.IsLower)) errors.Add("Debe contener una minúscula.");
        if (_o.RequireDigit && !password.Any(char.IsDigit)) errors.Add("Debe contener un dígito.");
        if (_o.RequireSpecialChar && password.All(char.IsLetterOrDigit)) errors.Add("Debe contener un carácter especial.");
        return errors;
    }

    public void EnsureValid(string? password, string field = "newPassword")
    {
        var errors = Validate(password);
        if (errors.Count > 0)
            throw AppException.Validation(field, errors.ToArray());
    }

    /// <summary>Genera un password aleatorio que cumple la política vigente.</summary>
    public string Generate()
    {
        var length = Math.Max(_o.MinLength, 16);
        var chars = new List<char>(length)
        {
            SecretGenerator.Pick(Upper),
            SecretGenerator.Pick(Lower),
            SecretGenerator.Pick(Digits),
            SecretGenerator.Pick(Special)
        };
        var all = Upper + Lower + Digits + Special;
        while (chars.Count < length) chars.Add(SecretGenerator.Pick(all));

        var buffer = chars.ToArray();
        SecretGenerator.Shuffle(buffer);
        return new string(buffer);
    }
}
