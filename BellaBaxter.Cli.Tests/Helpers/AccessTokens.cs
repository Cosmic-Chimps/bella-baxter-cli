using System.Text;
using System.Text.Json;

namespace BellaBaxter.Cli.Tests.Helpers;

/// <summary>An access token the CLI can read the <c>iss</c> of (#2265): unsigned, which is all <c>AuthService</c> reads.</summary>
public static class AccessTokens
{
    public const string BellaRealmIssuer = "https://auth.example.test/realms/bella-baxter";

    /// <param name="issuer">The <c>iss</c> claim; null leaves it out.</param>
    public static string WithIssuer(string? issuer)
    {
        var claims = new Dictionary<string, object> { ["sub"] = "user" };
        if (issuer is not null)
            claims["iss"] = issuer;
        return $"{B64("""{"alg":"none"}""")}.{B64(JsonSerializer.Serialize(claims))}.sig";
    }

    private static string B64(string json) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
