using System.Net;
using BellaBaxter.Cli.Tests.Helpers;
using BellaCli.Services;

namespace BellaBaxter.Cli.Tests.Services;

/// <summary>
/// A login now lives up to 30 days as an OFFLINE session, so <c>bella logout</c> must end it on the server: deleting <c>tokens.json</c>
/// alone would leave a copy of that file usable for the rest of the 30 days. The refresh token goes to the revocation endpoint of the
/// sign-in server the login came from and nowhere else, and a server that cannot be reached never stops the local sign-out.
/// </summary>
[Collection(ApiUrlEnvironmentCollection.Name)]
public class LogoutRevokesTheServerSessionTests : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string RefreshToken = "SENTINEL-refresh-token-never-shown";
    private static readonly string[] Variables = ["BELLA_BAXTER_URL", "BAXTER_URL"];
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bella-revoke-" + Guid.NewGuid().ToString("N"));
    private readonly string _originalCwd = Directory.GetCurrentDirectory();
    private readonly Dictionary<string, string?> _original = [];

    public LogoutRevokesTheServerSessionTests()
    {
        foreach (var v in Variables)
        {
            _original[v] = Environment.GetEnvironmentVariable(v);
            Environment.SetEnvironmentVariable(v, null);
        }
        Directory.CreateDirectory(_dir);
        Directory.SetCurrentDirectory(_dir);
    }

    public void Dispose()
    {
        Directory.SetCurrentDirectory(_originalCwd);
        foreach (var (k, v) in _original)
            Environment.SetEnvironmentVariable(k, v);
        try { Directory.Delete(_dir, recursive: true); } catch { /* best effort */ }
    }

    private sealed record Seen(string Url, string Body);

    private sealed class Keycloak(HttpStatusCode revoke, Exception? fail = null) : HttpMessageHandler
    {
        public List<Seen> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(new Seen(request.RequestUri!.ToString(), request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken)));
            var path = request.RequestUri.AbsolutePath;
            if (path == "/api/v1/auth/config")
                return Json("""{"keycloakUrl":"https://auth.example.test","realm":"bella-baxter","cliClientId":"bella-cli"}""");
            if (path.EndsWith("/protocol/openid-connect/revoke", StringComparison.Ordinal))
                return fail is null ? new HttpResponseMessage(revoke) : throw fail;
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        private static HttpResponseMessage Json(string text) =>
            new(HttpStatusCode.OK) { Content = new StringContent(text, System.Text.Encoding.UTF8, "application/json") };
    }

    private sealed class Login(StoredTokens? tokens) : CredentialStore
    {
        public override StoredTokens? LoadTokens() => tokens;
    }

    private static StoredTokens Stored() =>
        new(AccessTokens.WithIssuer(AccessTokens.BellaRealmIssuer), RefreshToken, DateTimeOffset.UtcNow.AddMinutes(10), Origin: "https://api.example.test");

    private AuthService Auth(StoredTokens? tokens, Keycloak keycloak) =>
        new(new ConfigService(new BellaConfig("https://api.example.test")), new Login(tokens), new HttpClient(keycloak),
            new AuthConfigCache(_dir, TimeProvider.System));

    [Fact]
    public async Task The_refresh_token_is_sent_to_the_revocation_endpoint_of_the_login_server_and_only_there()
    {
        var keycloak = new Keycloak(HttpStatusCode.OK);

        var revoked = await Auth(Stored(), keycloak).RevokeSessionAsync(Ct);

        Assert.True(revoked);
        var sent = Assert.Single(keycloak.Requests, r => r.Body.Contains(RefreshToken, StringComparison.Ordinal));
        Assert.Equal("https://auth.example.test/realms/bella-baxter/protocol/openid-connect/revoke", sent.Url);
        Assert.Contains("client_id=bella-cli", sent.Body, StringComparison.Ordinal);
        Assert.Contains("token_type_hint=refresh_token", sent.Body, StringComparison.Ordinal);
        // The token is never in a URL (a URL is logged by proxies).
        Assert.DoesNotContain(keycloak.Requests, r => r.Url.Contains(RefreshToken, StringComparison.Ordinal));
    }

    [Fact]
    public async Task With_no_stored_login_nothing_is_sent()
    {
        var keycloak = new Keycloak(HttpStatusCode.OK);

        Assert.False(await Auth(null, keycloak).RevokeSessionAsync(Ct));
        Assert.Empty(keycloak.Requests);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task A_refusal_is_reported_as_not_revoked_and_never_throws(HttpStatusCode status)
    {
        Assert.False(await Auth(Stored(), new Keycloak(status)).RevokeSessionAsync(Ct));
    }

    [Fact]
    public async Task An_unreachable_server_is_reported_as_not_revoked_and_never_throws_or_shows_the_token()
    {
        var keycloak = new Keycloak(HttpStatusCode.OK, new HttpRequestException("connection refused"));

        Assert.False(await Auth(Stored(), keycloak).RevokeSessionAsync(Ct));
    }
}
