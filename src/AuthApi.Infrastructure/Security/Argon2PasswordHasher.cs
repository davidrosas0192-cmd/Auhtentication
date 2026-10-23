using System.Security.Cryptography;
using System.Text;
using AuthApi.Application.Abstractions;
using AuthApi.Application.Options;
using Konscious.Security.Cryptography;
using Microsoft.Extensions.Options;

namespace AuthApi.Infrastructure.Security;

/// <summary>Argon2id con formato PHC: <c>$argon2id$v=19$m=..,t=..,p=..$salt$hash</c>. Los parámetros viajan en el hash.</summary>
public sealed class Argon2PasswordHasher : IPasswordHasher
{
    private const string Prefix = "argon2id";
    private const int Version = 19;

    private readonly Argon2Options _options;
    private readonly string _dummyHash;

    public Argon2PasswordHasher(IOptions<Argon2Options> options)
    {
        _options = options.Value;
        _dummyHash = Hash(Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)));
    }

    public string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(_options.SaltSize);
        var hash = Compute(password, salt, _options.MemorySizeKb, _options.Iterations, _options.DegreeOfParallelism, _options.HashSize);
        return $"${Prefix}$v={Version}$m={_options.MemorySizeKb},t={_options.Iterations},p={_options.DegreeOfParallelism}${B64(salt)}${B64(hash)}";
    }

    public bool Verify(string password, string? hash)
    {
        // Con hash nulo se verifica contra uno ficticio para que la respuesta tarde lo mismo (anti user-enumeration).
        var isDummy = hash is null;
        var parsed = Parse(hash ?? _dummyHash);
        if (parsed is null) return false;

        var (memory, iterations, parallelism, salt, expected) = parsed.Value;
        var actual = Compute(password, salt, memory, iterations, parallelism, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected) && !isDummy;
    }

    private static byte[] Compute(string password, byte[] salt, int memoryKb, int iterations, int parallelism, int hashSize)
    {
        using var argon = new Argon2id(Encoding.UTF8.GetBytes(password))
        {
            Salt = salt,
            MemorySize = memoryKb,
            Iterations = iterations,
            DegreeOfParallelism = parallelism
        };
        return argon.GetBytes(hashSize);
    }

    private static (int Memory, int Iterations, int Parallelism, byte[] Salt, byte[] Hash)? Parse(string encoded)
    {
        var parts = encoded.Split('$', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 5 || parts[0] != Prefix || parts[1] != $"v={Version}") return null;

        try
        {
            var p = parts[2].Split(',').Select(x => int.Parse(x[(x.IndexOf('=') + 1)..])).ToArray();
            return (p[0], p[1], p[2], FromB64(parts[3]), FromB64(parts[4]));
        }
        catch (Exception ex) when (ex is FormatException or IndexOutOfRangeException)
        {
            return null;
        }
    }

    private static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=');

    private static byte[] FromB64(string value) =>
        Convert.FromBase64String(value.PadRight(value.Length + (4 - value.Length % 4) % 4, '='));
}
