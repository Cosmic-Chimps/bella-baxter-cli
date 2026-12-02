using System.Web;
using BellaCli.Infrastructure;
using BellaCli.Services;

namespace BellaBaxter.Cli.Tests.Services;

/// <summary>
/// What a browser login asks Keycloak for. A <c>bella login</c> lasts up to 30 days (7 without use; Security, 2026-12-02), which only
/// an OFFLINE session can do: an ordinary client session is capped by the realm's SSO session (24 h idle, 7 d max) and Keycloak
/// refuses a client limit above it. So the CLI asks for <c>offline_access</c> (#1610 had removed it when the limit was a day), and the
/// server bounds that offline session through the <c>bella-cli</c> client's own offline limits.
/// </summary>
public class LoginScopeTests
{
    private static string[] RequestedScopes()
    {
        var url = AuthService.BuildAuthorizationUrl(
            new AuthConfig("https://auth.example", "bella-baxter", "bella-cli"), "challenge", "http://localhost:5555/callback");
        var scope = HttpUtility.ParseQueryString(new Uri(url).Query)["scope"];
        return scope!.Split(' ', StringSplitOptions.RemoveEmptyEntries);
    }

    [Fact]
    public void A_browser_login_requests_offline_access_so_the_session_can_last_the_declared_30_days()
    {
        Assert.Contains("offline_access", RequestedScopes());
    }

    [Fact]
    public void A_browser_login_still_requests_the_identity_scopes_it_reads()
    {
        // The CLI reads tenant_* and the profile from the token it gets back.
        Assert.Equal(["openid", "profile", "email", "offline_access"], RequestedScopes());
    }

    [Fact]
    public void The_login_scope_has_one_definition()
    {
        // BuildAuthorizationUrl is the only place a login scope is built; a second literal is how the two drift apart.
        var source = File.ReadAllText(Path.Combine(CliSourceRoot(), "Services", "AuthService.cs"));
        Assert.Equal(1, CountOf(source, "\"openid profile email offline_access\""));
        Assert.Contains("q[\"scope\"] = LoginScope;", source, StringComparison.Ordinal);
    }

    private static int CountOf(string text, string needle)
    {
        var count = 0;
        for (var i = text.IndexOf(needle, StringComparison.Ordinal); i >= 0; i = text.IndexOf(needle, i + needle.Length, StringComparison.Ordinal))
            count++;
        return count;
    }

    private static string CliSourceRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "BellaBaxter.Cli", "Services", "AuthService.cs")))
            dir = dir.Parent;
        return Path.Combine(dir?.FullName ?? throw new InvalidOperationException("BellaBaxter.Cli/Services/AuthService.cs was not found above the test binaries."), "BellaBaxter.Cli");
    }
}
