using System.Security.Cryptography;
using System.Text;

namespace AuthApi.Application.Security;

public static class Hashing
{
    public static string Sha256(string value) =>
        Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    /// <summary>Hash de OTP/recovery code con sal por entidad para impedir tablas precalculadas de códigos cortos.</summary>
    public static string HashCode(Guid salt, string code) => Sha256($"{salt:N}:{code}");

    public static bool FixedEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
}

public static class SecretGenerator
{
    public static string Digits(int length)
    {
        var chars = new char[length];
        for (var i = 0; i < length; i++)
            chars[i] = (char)('0' + RandomNumberGenerator.GetInt32(10));
        return new string(chars);
    }

    public static string OpaqueToken(int byteCount) =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(byteCount))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static char Pick(string alphabet) => alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];

    public static void Shuffle(Span<char> chars) => RandomNumberGenerator.Shuffle(chars);
}
