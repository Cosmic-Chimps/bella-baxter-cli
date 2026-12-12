using System.Net;
using System.Net.Http.Headers;
using System.Text;
using BellaBaxter.Cli.Tests.Helpers;
using BellaCli.Commands;
using BellaCli.Infrastructure;
using BellaCli.Services;

namespace BellaBaxter.Cli.Tests.Services;

/// <summary>
/// #2265 — the CLI half. A refresh used to ask <c>GET /api/v1/auth/config</c> every time, the server limits that route per client address,
/// and a 429 ended in the framework's text. Now the answer is cached per exact origin (<see cref="AuthConfigCache"/>), a 429 is waited out
/// within a bound and otherwise reported by the request it came from, a failed refresh drops the cache, and a refresh token is never sent
/// to a sign-in server other than the one the stored login's <c>iss</c> names (Security's condition 4).
/// </summary>
[Collection(ApiUrlEnvironmentCollection.Name)]
public class AuthConfigCachingAndThrottleTests : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string ApiUrl = "https://api.example.test";
    private const string ApiHost = "api.example.test";
    private const string AuthHost = "auth.example.test";
    private const string Keycloak = "https://" + AuthHost;
    private const string RefreshToken = "SENTINEL-refresh-token-never-shown";
    private const string ConfigPath = "/api/v1/auth/config";
    private const string TokenPath = "/realms/bella-baxter/protocol/openid-connect/token";
    private const string RevokePath = "/realms/bella-baxter/protocol/openid-connect/revoke";

    // The server address walks up from the working directory for a .bella and reads the address variables: an empty directory and no
    // variables, so neither the repository's .bella nor the developer's environment decides a test.
    private static readonly string[] Variables = ["BELLA_BAXTER_URL", "BAXTER_URL"];
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bella-authcfg-svc-" + Guid.NewGuid().ToString("N"));
    private readonly string _originalCwd = Directory.GetCurrentDirectory();
    private readonly Dictionary<string, string?> _original = [];
    private readonly AuthConfigCacheTests.FakeTime _time = new();
    private readonly List<TimeSpan> _waits = [];

    public AuthConfigCachingAndThrottleTests()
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

    // ── the world: a scripted server, an in-memory login, a cache in the test's own directory ─────────────────────────────

    private sealed record Seen(string Method, string Url, string Body)
    {
        public string Path => new Uri(Url).AbsolutePath;
    }

    private delegate HttpResponseMessage Answer();

    private sealed class Server : HttpMessageHandler
    {
        private readonly Dictionary<string, Queue<Answer>> _answers = [];
        private int _rotations;
        public List<Seen> Requests { get; } = [];
        public Action<Seen>? Inspect { get; set; }

        /// <summary>The answers to a path, in order; the last one repeats once the rest are used.</summary>
        public Server On(string path, params Answer[] answers)
        {
            _answers[path] = new Queue<Answer>(answers);
            return this;
        }

        public IEnumerable<Seen> To(string path) => Requests.Where(r => r.Path == path);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var seen = new Seen(request.Method.Method, request.RequestUri!.ToString(),
                request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken));
            Requests.Add(seen);
            Inspect?.Invoke(seen);
            if (!_answers.TryGetValue(seen.Path, out var queue))
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            return (queue.Count > 1 ? queue.Dequeue() : queue.Peek())();
        }

        /// <summary>A token endpoint that answers 200 and rotates: every answer carries a new refresh token and an access token naming <paramref name="issuer"/>.</summary>
        public Answer Rotating(string issuer = AccessTokens.BellaRealmIssuer) => () =>
            Json(HttpStatusCode.OK,
                $$"""{"access_token":"{{AccessTokens.WithIssuer(issuer)}}","refresh_token":"refresh-{{++_rotations}}","expires_in":900,"token_type":"Bearer"}""");
    }

    private static HttpResponseMessage Json(HttpStatusCode status, string text) =>
        new(status) { Content = new StringContent(text, Encoding.UTF8, "application/json") };

    private static Answer Config(string clientId = "bella-cli", string keycloak = Keycloak, string? issuer = "default") => () =>
    {
        var issuerField = issuer is null ? "" : $$""","issuer":"{{(issuer == "default" ? keycloak + "/realms/bella-baxter" : issuer)}}" """;
        return Json(HttpStatusCode.OK, $$"""{"keycloakUrl":"{{keycloak}}","realm":"bella-baxter","cliClientId":"{{clientId}}"{{issuerField}}}""");
    };

    private static Answer Status(HttpStatusCode status, string? retryAfter = null) => () =>
    {
        var response = new HttpResponseMessage(status) { Content = new StringContent("try later") };
        if (retryAfter is not null)
            response.Headers.RetryAfter = RetryConditionHeaderValue.Parse(retryAfter);
        return response;
    };

    private static Answer Throws(Exception ex) => () => throw ex;

    private static Answer TimedOut() => Throws(new TaskCanceledException("The request was canceled due to the configured HttpClient.Timeout.", new TimeoutException()));

    private sealed class MemoryLogin(StoredTokens? initial) : CredentialStore
    {
        public StoredTokens? Tokens { get; set; } = initial;
        public override StoredTokens? LoadTokens() => Tokens;
        public override void SaveTokens(StoredTokens tokens) => Tokens = tokens;
        public override StoredApiKey? LoadApiKey() => null;
        public override void ClearTokens() => Tokens = null;
        public override void ClearApiKey() { }
    }

    private static StoredTokens Stored(string? issuer = AccessTokens.BellaRealmIssuer, string origin = ApiUrl) =>
        new(AccessTokens.WithIssuer(issuer), RefreshToken, DateTimeOffset.UtcNow.AddHours(-2), Origin: origin);

    private AuthConfigCache NewCache() => new(Path.Combine(_dir, "state"), _time);

    private (AuthService Auth, MemoryLogin Login, AuthConfigCache Cache) Build(Server server, StoredTokens? tokens = null, string apiUrl = ApiUrl)
    {
        var cache = NewCache();
        var login = new MemoryLogin(tokens ?? Stored());
        var auth = new AuthService(new ConfigService(new BellaConfig(apiUrl)), login, new HttpClient(server), cache,
            (wait, _) => { _waits.Add(wait); return Task.CompletedTask; });
        return (auth, login, cache);
    }

    private static AuthConfig CachedConfig(string clientId = "bella-cli") =>
        AuthConfig.FromServer(Keycloak, "bella-baxter", clientId, Keycloak + "/realms/bella-baxter");

    // ── the cache stops the 12 requests ───────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task Twelve_refreshes_against_one_server_ask_for_the_auth_config_once()
    {
        var server = new Server().On(ConfigPath, Config());
        server.On(TokenPath, server.Rotating());
        var (auth, login, _) = Build(server);

        for (var i = 0; i < 12; i++)
            await auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct);

        Assert.Single(server.To(ConfigPath));              // before #2265: 12
        Assert.Equal(12, server.To(TokenPath).Count());
        Assert.Equal("refresh-12", login.Tokens!.RefreshToken);
    }

    [Fact]
    public async Task A_refresh_for_another_origin_never_reads_the_cache_of_the_first()
    {
        const string b = "https://b.example.test";
        var server = new Server().On(ConfigPath, Config(keycloak: "https://auth.b.example.test"));
        server.On("/realms/bella-baxter/protocol/openid-connect/token", server.Rotating("https://auth.b.example.test/realms/bella-baxter"));
        var (auth, login, cache) = Build(server, Stored("https://auth.b.example.test/realms/bella-baxter", b), b);
        cache.Put(ApiUrl, CachedConfig()); // only A is cached

        await auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct);

        var get = Assert.Single(server.To(ConfigPath));
        Assert.Equal("b.example.test", new Uri(get.Url).Host);
        Assert.Equal("auth.b.example.test", new Uri(Assert.Single(server.To(TokenPath)).Url).Host);
    }

    [Fact]
    public async Task An_entry_older_than_24_hours_is_not_used_and_a_config_get_is_sent()
    {
        var server = new Server().On(ConfigPath, Config());
        server.On(TokenPath, server.Rotating());
        var (auth, login, cache) = Build(server);
        cache.Put(ApiUrl, CachedConfig());

        _time.Advance(TimeSpan.FromHours(23));
        await auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct);
        Assert.Empty(server.To(ConfigPath));

        _time.Advance(TimeSpan.FromHours(2)); // 25 h since it was fetched
        await auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct);
        Assert.Single(server.To(ConfigPath));
    }

    // ── Security (4): the refresh token is never sent to a sign-in server the login did not come from ──────────────────────

    private Server NothingWithTheTokenMayBeSent(Answer config)
    {
        var server = new Server().On(ConfigPath, config);
        server.Inspect = seen =>
        {
            if (seen.Method != "GET" || seen.Body.Contains(RefreshToken, StringComparison.Ordinal) || seen.Url.Contains(RefreshToken, StringComparison.Ordinal))
                throw new Xunit.Sdk.XunitException($"{seen.Method} {seen.Url} was sent although the issuer did not match: {seen.Body}");
        };
        return server;
    }

    public static TheoryData<string, string?, string?> IssuerMismatches() => new()
    {
        // stored iss                                       config: keycloakUrl                     config: issuer field
        { "https://old.example/realms/bella-baxter",        "https://new.example",                  "default" },
        { "missing",                                        Keycloak,                               "default" }, // no iss claim at all
        { AccessTokens.BellaRealmIssuer,                    Keycloak,                               "https://elsewhere.example/realms/bella-baxter" }, // the server's own two fields disagree
        { "https://auth.example.test/realms/other-realm",   Keycloak,                               "default" },
    };

    private static StoredTokens StoredWithIssuer(string iss) => Stored(iss == "missing" ? null : iss);

    [Theory]
    [MemberData(nameof(IssuerMismatches))]
    public async Task A_changed_issuer_asks_for_a_new_login_and_sends_the_refresh_token_nowhere(string storedIss, string? keycloak, string? issuer)
    {
        var server = NothingWithTheTokenMayBeSent(Config(keycloak: keycloak!, issuer: issuer));
        var (auth, login, cache) = Build(server, StoredWithIssuer(storedIss));

        var thrown = await Assert.ThrowsAsync<SessionExpiredException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        Assert.Equal(SessionEndKind.IssuerChanged, thrown.Kind);
        Assert.Equal("session_issuer_changed", thrown.Code);
        Assert.Contains("Run `bella login`", thrown.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(RefreshToken, thrown.ToString(), StringComparison.Ordinal);
        Assert.Null(cache.Get(ApiUrl)); // the entry that named it is gone
        Assert.Equal(RefreshToken, login.Tokens!.RefreshToken); // and the login itself is untouched
    }

    [Fact]
    public async Task A_cached_config_with_another_issuer_sends_nothing_at_all_and_is_dropped()
    {
        var server = NothingWithTheTokenMayBeSent(Config());
        var (auth, login, cache) = Build(server, Stored("https://old.example/realms/bella-baxter"));
        cache.Put(ApiUrl, CachedConfig());

        await Assert.ThrowsAsync<SessionExpiredException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        Assert.Empty(server.Requests);
        Assert.Null(cache.Get(ApiUrl));
    }

    [Fact]
    public async Task The_message_for_a_changed_issuer_names_the_new_host_only_and_is_reduced_to_itself_by_the_writers()
    {
        var server = NothingWithTheTokenMayBeSent(Config(keycloak: "https://new.example:8443/kc"));
        var (auth, login, _) = Build(server, Stored("https://old.example/realms/bella-baxter"));

        var thrown = await Assert.ThrowsAsync<SessionExpiredException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        Assert.Equal(SessionExpiredException.IssuerChangedSentence("new.example"), thrown.Message);
        Assert.Equal(thrown.Message, SessionExpiredException.Normalize("Failed to list projects: " + thrown.Message));
    }

    [Fact]
    public async Task Revoking_a_session_whose_issuer_changed_sends_nothing_and_says_it_was_not_revoked()
    {
        var server = NothingWithTheTokenMayBeSent(Config(keycloak: "https://new.example"));
        var (auth, _, cache) = Build(server, Stored("https://old.example/realms/bella-baxter"));

        Assert.False(await auth.RevokeSessionAsync(Ct));

        Assert.Null(cache.Get(ApiUrl));
        Assert.DoesNotContain(server.Requests, r => r.Path == RevokePath);
    }

    [Fact]
    public async Task Logout_after_an_issuer_change_removes_the_tokens_and_the_cache_and_says_the_session_was_not_revoked_on_the_server()
    {
        var server = NothingWithTheTokenMayBeSent(Config(keycloak: "https://new.example"));
        var (auth, login, cache) = Build(server, Stored("https://old.example/realms/bella-baxter"));
        cache.Put(ApiUrl, CachedConfig());
        var said = new Said();
        var command = new LogoutCommand(auth, login, new NoDekLeases(), said);

        var exit = await command.ExecuteAsync(null!, new LogoutSettings { Force = true }, Ct);

        Assert.Equal(0, exit);
        Assert.Empty(server.Requests);                     // the cache named the new server; nothing was sent to it
        Assert.Null(login.Tokens);                         // the local login is gone
        Assert.Null(cache.Get(ApiUrl));
        Assert.False(File.Exists(Path.Combine(_dir, "state", "auth-config.json")));
        Assert.Contains(said.Lines, line => line.Contains("not revoked on the server", StringComparison.Ordinal));
    }

    private sealed class Said : IOutputWriter
    {
        public List<string> Lines { get; } = [];
        public Task StatusAsync(string message, Func<Task> work) => work();
        public Task StatusAsync(string message, Func<Action<string>, Task> work) => work(_ => { });
        public void WriteObject<T>(T obj) { }
        public void WriteList<T>(IEnumerable<T> items) { }
        public void WriteTable(string[] headers, IEnumerable<string[]> rows) { }
        public void WriteSuccess(string message) => Lines.Add(message);
        public void WriteError(string message, string? code = null) => Lines.Add(message);
        public void WriteWarning(string message) => Lines.Add(message);
        public void WriteInfo(string message) => Lines.Add(message);
    }

    private sealed class NoDekLeases : DekLeaseCache
    {
        public override void Clear() { } // never the developer's real lease directory
    }

    // ── Retry-After, within a bound ───────────────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task A_429_on_the_config_get_is_waited_out_as_the_server_asked_and_the_refresh_succeeds()
    {
        var server = new Server().On(ConfigPath, Status(HttpStatusCode.TooManyRequests, "2"), Config());
        server.On(TokenPath, server.Rotating());
        var (auth, login, _) = Build(server);

        await auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct);

        Assert.Equal([TimeSpan.FromSeconds(2)], _waits);
        Assert.Equal(2, server.To(ConfigPath).Count());
        Assert.Equal("refresh-1", login.Tokens!.RefreshToken);
    }

    [Fact]
    public async Task A_503_with_Retry_After_on_the_config_get_is_retried()
    {
        var server = new Server().On(ConfigPath, Status(HttpStatusCode.ServiceUnavailable, "1"), Config());
        server.On(TokenPath, server.Rotating());
        var (auth, login, _) = Build(server);

        await auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct);

        Assert.Equal([TimeSpan.FromSeconds(1)], _waits);
        Assert.Equal(2, server.To(ConfigPath).Count());
    }

    [Fact]
    public async Task A_503_without_Retry_After_on_the_config_get_is_not_retried()
    {
        var server = new Server().On(ConfigPath, Status(HttpStatusCode.ServiceUnavailable));
        var (auth, login, _) = Build(server);

        var thrown = await Assert.ThrowsAsync<HttpRequestException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, thrown.StatusCode);
        Assert.Single(server.Requests);
        Assert.Empty(_waits);
    }

    [Fact]
    public async Task A_429_on_the_token_post_is_waited_out_and_the_refresh_gives_new_tokens_without_a_new_login()
    {
        var server = new Server().On(ConfigPath, Config());
        var rotating = server.Rotating();
        server.On(TokenPath, Status(HttpStatusCode.TooManyRequests, "1"), rotating);
        var (auth, login, _) = Build(server);

        var tokens = await auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct);

        Assert.Equal([TimeSpan.FromSeconds(1)], _waits);
        Assert.Equal(2, server.To(TokenPath).Count());
        Assert.Equal("refresh-1", tokens.RefreshToken);
        Assert.Equal("refresh-1", login.Tokens!.RefreshToken);
        // the retried request is a whole one: same grant, same token, body rebuilt
        Assert.All(server.To(TokenPath), r => Assert.Contains("refresh_token=" + RefreshToken, r.Body, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_Retry_After_as_an_http_date_is_honoured()
    {
        var date = DateTimeOffset.UtcNow.AddSeconds(5).ToString("R");
        var server = new Server().On(ConfigPath, Status(HttpStatusCode.TooManyRequests, date), Config());
        server.On(TokenPath, server.Rotating());
        var (auth, login, _) = Build(server);

        await auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct);

        var wait = Assert.Single(_waits);
        Assert.InRange(wait.TotalSeconds, 1, 5);
    }

    // ── beyond the bound: reported by the request it came from, never by the framework's text ─────────────────────────────

    private static void AssertNamesTheRequest(SignInThrottledException thrown, ThrottledRequest request, string phrase, string host, string tryAgain)
    {
        Assert.Equal(request, thrown.Request);
        Assert.Equal(HttpStatusCode.TooManyRequests, thrown.StatusCode);
        Assert.Equal(host, thrown.Host);
        Assert.Contains($"{phrase} ({host})", thrown.Message, StringComparison.Ordinal);
        Assert.Contains("HTTP 429", thrown.Message, StringComparison.Ordinal);
        Assert.Contains(tryAgain, thrown.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("Response status code", thrown.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("/", thrown.Message, StringComparison.Ordinal);   // no path, no scheme
        Assert.DoesNotContain("?", thrown.Message, StringComparison.Ordinal);   // no query
        Assert.DoesNotContain(RefreshToken, thrown.ToString(), StringComparison.Ordinal);
    }

    private const string ConfigPhrase = "The Bella API's sign-in configuration";
    private const string TokenPhrase = "The identity provider's token endpoint";

    [Fact]
    public async Task A_429_on_the_config_get_beyond_the_bound_waits_nothing_and_names_the_Bella_API()
    {
        var server = new Server().On(ConfigPath, Status(HttpStatusCode.TooManyRequests, "120"));
        var (auth, login, _) = Build(server);

        var thrown = await Assert.ThrowsAsync<SignInThrottledException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        AssertNamesTheRequest(thrown, ThrottledRequest.SignInConfiguration, ConfigPhrase, ApiHost, "Try again in 120 seconds.");
        Assert.Empty(_waits);
        Assert.Single(server.Requests);
        Assert.Equal(RefreshToken, login.Tokens!.RefreshToken); // stored tokens untouched
        Assert.IsAssignableFrom<HttpRequestException>(thrown);  // a throttle, never an expiry
        Assert.IsNotAssignableFrom<SessionExpiredException>(thrown);
    }

    [Fact]
    public async Task A_429_on_the_token_post_beyond_the_bound_waits_nothing_and_names_the_identity_provider()
    {
        var server = new Server().On(ConfigPath, Config()).On(TokenPath, Status(HttpStatusCode.TooManyRequests, "120"));
        var (auth, login, _) = Build(server);
        var before = login.Tokens;

        var thrown = await Assert.ThrowsAsync<SignInThrottledException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        AssertNamesTheRequest(thrown, ThrottledRequest.TokenEndpoint, TokenPhrase, AuthHost, "Try again in 120 seconds.");
        Assert.Empty(_waits);
        Assert.Single(server.To(TokenPath));
        Assert.Same(before, login.Tokens);
    }

    [Fact]
    public async Task A_429_with_no_usable_Retry_After_says_try_again_later_and_still_names_its_request()
    {
        var server = new Server().On(ConfigPath, Status(HttpStatusCode.TooManyRequests));
        var (auth, login, _) = Build(server);

        var thrown = await Assert.ThrowsAsync<SignInThrottledException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        AssertNamesTheRequest(thrown, ThrottledRequest.SignInConfiguration, ConfigPhrase, ApiHost, "Try again later.");
        Assert.Empty(_waits);
    }

    [Theory]
    [InlineData(ThrottledRequest.SignInConfiguration)]
    [InlineData(ThrottledRequest.TokenEndpoint)]
    public async Task Retries_used_up_within_the_bound_stop_at_three_attempts_and_30_seconds_and_name_the_request(ThrottledRequest request)
    {
        var throttled = Status(HttpStatusCode.TooManyRequests, "10");
        var server = request == ThrottledRequest.SignInConfiguration
            ? new Server().On(ConfigPath, throttled)
            : new Server().On(ConfigPath, Config()).On(TokenPath, throttled);
        var path = request == ThrottledRequest.SignInConfiguration ? ConfigPath : TokenPath;
        var (auth, login, _) = Build(server);

        var thrown = await Assert.ThrowsAsync<SignInThrottledException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        Assert.Equal(AuthService.MaxAttempts, server.To(path).Count());
        Assert.True(_waits.Count <= 2 && _waits.Sum(w => w.TotalSeconds) <= 30, $"waited {string.Join(",", _waits)}");
        Assert.Equal(request, thrown.Request);
        if (request == ThrottledRequest.SignInConfiguration)
            AssertNamesTheRequest(thrown, request, ConfigPhrase, ApiHost, "Try again in 10 seconds.");
        else
            AssertNamesTheRequest(thrown, request, TokenPhrase, AuthHost, "Try again in 10 seconds.");
    }

    [Fact]
    public async Task A_wait_that_does_not_fit_in_what_is_left_of_the_30_seconds_is_not_taken()
    {
        var server = new Server().On(ConfigPath, Status(HttpStatusCode.TooManyRequests, "20"));
        var (auth, login, _) = Build(server);

        var thrown = await Assert.ThrowsAsync<SignInThrottledException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        Assert.Equal([TimeSpan.FromSeconds(20)], _waits); // 20 fits; a second 20 would make 40
        Assert.Equal(2, server.To(ConfigPath).Count());
        Assert.Contains("Try again in 20 seconds.", thrown.Message, StringComparison.Ordinal);
    }

    // ── a token POST is never sent twice after anything but a 429 ───────────────────────────────────────────────────────────

    public static TheoryData<string> NonThrottleFailures() => new() { "503 with Retry-After", "500", "timeout" };

    [Theory]
    [MemberData(nameof(NonThrottleFailures))]
    public async Task The_token_post_is_sent_exactly_once_after_a_5xx_or_a_timeout(string failure)
    {
        Answer answer = failure switch
        {
            "503 with Retry-After" => Status(HttpStatusCode.ServiceUnavailable, "1"),
            "500" => Status(HttpStatusCode.InternalServerError),
            _ => TimedOut(),
        };
        var server = new Server().On(ConfigPath, Config());
        server.On(TokenPath, answer, server.Rotating()); // a second presentation would succeed: the test would see it
        var (auth, login, _) = Build(server);

        await Assert.ThrowsAnyAsync<Exception>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        Assert.Single(server.To(TokenPath));
        Assert.Empty(_waits);
        Assert.Equal(RefreshToken, login.Tokens!.RefreshToken);
    }

    // ── a failed refresh drops the cache ─────────────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task A_failed_refresh_on_a_cached_config_refetches_once_and_with_the_same_answer_rethrows_the_original_after_one_post()
    {
        var server = new Server().On(ConfigPath, Config());
        server.On(TokenPath, Status(HttpStatusCode.InternalServerError), server.Rotating());
        var (auth, login, cache) = Build(server);
        cache.Put(ApiUrl, CachedConfig());

        var thrown = await Assert.ThrowsAsync<HttpRequestException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        Assert.Equal(HttpStatusCode.InternalServerError, thrown.StatusCode); // the original failure
        Assert.Single(server.To(TokenPath));                                 // the token was presented once
        Assert.Single(server.To(ConfigPath));                                // the config asked for once more
        Assert.NotNull(cache.Get(ApiUrl));                                   // and the fresh answer is what is cached now
    }

    [Fact]
    public async Task A_failed_refresh_on_a_cached_config_that_the_server_now_describes_differently_keeps_the_fresh_one_and_presents_nothing_more()
    {
        // A refresh token is bound to the client it was issued to, so a new client id cannot make a second presentation succeed:
        // the failure is reported, and the NEXT refresh (after a new login) uses what the server says now.
        var server = new Server().On(ConfigPath, Config(clientId: "bella-cli-2"));
        server.On(TokenPath, Status(HttpStatusCode.Unauthorized), server.Rotating());
        var (auth, login, cache) = Build(server);
        cache.Put(ApiUrl, CachedConfig("bella-cli"));

        var thrown = await Assert.ThrowsAsync<SessionExpiredException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        Assert.Equal(SessionEndKind.ClientRejected, thrown.Kind);
        var post = Assert.Single(server.To(TokenPath));
        Assert.Contains("client_id=bella-cli&", post.Body + "&", StringComparison.Ordinal);
        Assert.Single(server.To(ConfigPath));
        Assert.Equal("bella-cli-2", cache.Get(ApiUrl)!.CliClientId);
    }

    [Fact]
    public async Task A_timeout_is_never_followed_by_a_second_presentation_even_when_the_config_changed()
    {
        var server = new Server().On(ConfigPath, Config(clientId: "bella-cli-2"));
        server.On(TokenPath, TimedOut(), server.Rotating());
        var (auth, login, cache) = Build(server);
        cache.Put(ApiUrl, CachedConfig("bella-cli"));

        await Assert.ThrowsAsync<TaskCanceledException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        Assert.Single(server.To(TokenPath));
    }

    [Fact]
    public async Task A_failed_refresh_on_a_freshly_fetched_config_removes_it_from_the_cache()
    {
        var server = new Server().On(ConfigPath, Config());
        server.On(TokenPath, Status(HttpStatusCode.InternalServerError));
        var (auth, login, cache) = Build(server);

        await Assert.ThrowsAsync<HttpRequestException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        Assert.Single(server.To(ConfigPath));
        Assert.Single(server.To(TokenPath));
        Assert.Null(cache.Get(ApiUrl)); // the next run asks the server again
    }

    [Fact]
    public async Task A_successful_refresh_leaves_the_config_cached()
    {
        var server = new Server().On(ConfigPath, Config());
        server.On(TokenPath, server.Rotating());
        var (auth, login, cache) = Build(server);

        await auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct);

        Assert.NotNull(cache.Get(ApiUrl));
    }

    [Fact]
    public async Task One_refresh_shares_one_30_second_budget_across_the_config_get_and_the_token_post()
    {
        // A refresh holds tokens.lock, which every other `bella` waits on: its waits are bounded as a whole, not per request.
        var server = new Server()
            .On(ConfigPath, Status(HttpStatusCode.TooManyRequests, "20"), Config())
            .On(TokenPath, Status(HttpStatusCode.TooManyRequests, "20"));
        var (auth, login, _) = Build(server);

        var thrown = await Assert.ThrowsAsync<SignInThrottledException>(() => auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct));

        Assert.Equal(ThrottledRequest.TokenEndpoint, thrown.Request);
        Assert.Equal([TimeSpan.FromSeconds(20)], _waits);
        Assert.Single(server.To(TokenPath));
    }

    [Fact]
    public async Task An_older_server_with_a_trailing_slash_on_its_keycloak_address_still_refreshes()
    {
        // Before #2265 the server built `issuer` from its configured address unchanged: "https://host/" gave "https://host//realms/r",
        // while its tokens carry "https://host/realms/r" (ServiceAuth trims the slash). That exact form is the same realm.
        var server = new Server().On(ConfigPath, Config(keycloak: Keycloak + "/"));
        server.On(TokenPath, server.Rotating());
        var (auth, login, _) = Build(server);

        var tokens = await auth.ExchangeRefreshTokenAsync(login.Tokens!, Ct);

        Assert.NotEqual(RefreshToken, tokens.RefreshToken);
        Assert.Equal("https://" + AuthHost + TokenPath, Assert.Single(server.To(TokenPath)).Url);
    }
}
