using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BellaCli.Services;

using BellaCli.Infrastructure;

public class AuthService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    /// <summary>Most requests one call sends when the server answers 429 with a <c>Retry-After</c> (#2265).</summary>
    internal const int MaxAttempts = 3;

    /// <summary>
    /// The most one PUBLIC call (a refresh, a login, a revocation) sleeps in total waiting for a <c>Retry-After</c>, across every request
    /// it sends: a refresh holds <c>tokens.lock</c>, which every other <c>bella</c> process waits on. A wait is taken only when what the
    /// server asked for fits in what is left of this; otherwise nothing is slept and the throttle is reported.
    /// </summary>
    internal static readonly TimeSpan RetryBudget = TimeSpan.FromSeconds(30);

    /// <summary>What is left of <see cref="RetryBudget"/> for one public call; every request that call sends draws on the same one.</summary>
    private sealed class WaitAllowance
    {
        public TimeSpan Left { get; set; } = RetryBudget;
    }

    private readonly ConfigService config;
    private readonly CredentialStore credentials;
    private readonly HttpClient http;
    private readonly AuthConfigCache configCache;
    private readonly Func<TimeSpan, CancellationToken, Task> delay;

    /// <param name="configCache">Defaults to <c>auth-config.json</c> in the credential directory.</param>
    /// <param name="delay">The sleep between throttled attempts; tests record the waits instead of taking them.</param>
    public AuthService(
        ConfigService config,
        CredentialStore credentials,
        HttpClient http,
        AuthConfigCache? configCache = null,
        Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        this.config = config;
        this.credentials = credentials;
        this.http = http;
        this.configCache = configCache ?? new AuthConfigCache(CredentialStore.StateDirectory, TimeProvider.System);
        this.delay = delay ?? Task.Delay;
    }

    // ── Discover auth config ─────────────────────────────────────────────────

    /// <summary>Asks the server for its auth config (retrying a 429 within the bound), whatever is cached.</summary>
    private async Task<AuthConfig> FetchConfigAsync(string apiUrl, WaitAllowance allowance, CancellationToken ct)
    {
        using var response = await SendWithRetryAsync(
            () => new HttpRequestMessage(HttpMethod.Get, $"{apiUrl}/api/v1/auth/config"),
            ThrottledRequest.SignInConfiguration, retryServiceUnavailable: true, allowance, ct);
        response.EnsureSuccessStatusCode();

        var body = await response.Content.ReadFromJsonAsync<AuthConfigResponse>(JsonOptions, ct)
            ?? throw new InvalidOperationException("Could not fetch auth config from server.");
        return AuthConfig.FromServer(body.KeycloakUrl, body.Realm, body.CliClientId, body.Issuer);
    }

    /// <summary>The config to use for <paramref name="apiUrl"/>: the cache's, for exactly that origin, else a fetch that is cached.</summary>
    private async Task<(AuthConfig Config, bool FromCache)> GetConfigAsync(string apiUrl, string? origin, WaitAllowance allowance, CancellationToken ct)
    {
        if (origin is not null && configCache.Get(origin) is { } cached)
            return (cached, true);
        return (await FetchAndCacheAsync(apiUrl, origin, allowance, ct), false);
    }

    private async Task<AuthConfig> FetchAndCacheAsync(string apiUrl, string? origin, WaitAllowance allowance, CancellationToken ct)
    {
        var fetched = await FetchConfigAsync(apiUrl, allowance, ct);
        if (origin is not null)
            configCache.Put(origin, fetched);
        return fetched;
    }

    // ── Bounded Retry-After ──────────────────────────────────────────────────

    /// <summary>
    /// Sends the request <paramref name="build"/> makes (rebuilt per attempt: a request and its content cannot be sent twice). Only a
    /// throttle is retried: 429, and, where <paramref name="retryServiceUnavailable"/>, a 503 that carries <c>Retry-After</c>. Never any
    /// other answer, a timeout or a connection error: a token request that got that far may have been processed, and presenting a
    /// rotated refresh token again ends the session (#824). At most <see cref="MaxAttempts"/> attempts per request, and a wait is taken
    /// only when it fits in what <paramref name="allowance"/> (the public call's share of <see cref="RetryBudget"/>) has left.
    ///
    /// <para>A 429 that cannot be waited out is a <see cref="SignInThrottledException"/> naming <paramref name="source"/> and the host.
    /// A 503 that cannot is returned as it is, for the caller to treat as it always did.</para>
    /// </summary>
    private async Task<HttpResponseMessage> SendWithRetryAsync(
        Func<HttpRequestMessage> build, ThrottledRequest source, bool retryServiceUnavailable, WaitAllowance allowance, CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            using var request = build();
            var host = request.RequestUri!.Host;
            var response = await http.SendAsync(request, ct);

            var status = (int)response.StatusCode;
            var wait = ParseRetryAfter(response);
            var throttled = status == 429;
            if (!throttled && !(retryServiceUnavailable && status == 503 && wait is not null))
                return response;

            var fits = wait is { } w && attempt < MaxAttempts && w <= allowance.Left;
            if (!fits)
            {
                if (!throttled)
                    return response;
                response.Dispose();
                throw new SignInThrottledException(source, host, wait);
            }

            response.Dispose();
            await delay(wait!.Value, ct);
            allowance.Left -= wait.Value;
        }
    }

    /// <summary>What the server's <c>Retry-After</c> (delta-seconds or an HTTP date) asks us to wait; null when it sent none we can use.</summary>
    private static TimeSpan? ParseRetryAfter(HttpResponseMessage response)
    {
        var retryAfter = response.Headers.RetryAfter;
        if (retryAfter?.Delta is { } delta)
            return delta < TimeSpan.Zero ? TimeSpan.Zero : delta;
        if (retryAfter?.Date is { } date)
        {
            var wait = date - DateTimeOffset.UtcNow;
            return wait < TimeSpan.Zero ? TimeSpan.Zero : wait;
        }
        return null;
    }

    // ── OAuth2 PKCE browser flow ─────────────────────────────────────────────

    public virtual async Task<StoredTokens> LoginWithBrowserAsync(CancellationToken ct = default)
    {
        // Advisory clients-1 — the tokens belong to the server they are obtained from; recorded so they
        // are never presented anywhere else.
        var apiUrl = config.ApiUrl;
        // A login always asks the server (the cache is for refreshes) and leaves the answer for the next refresh.
        var allowance = new WaitAllowance();
        var authConfig = await FetchAndCacheAsync(apiUrl, ConfigService.OriginOf(apiUrl), allowance, ct);
        var pkce = OAuth2PkceFlow.GenerateChallenge();
        var (listener, callbackUrl, _) = OAuth2PkceFlow.StartCallbackListener();

        var authUrl = BuildAuthorizationUrl(authConfig, pkce.CodeChallenge, callbackUrl);

        OAuth2PkceFlow.OpenBrowser(authUrl);

        var code = await OAuth2PkceFlow.WaitForCallbackAsync(listener, ct);
        var tokens = await ExchangeCodeAsync(authConfig, code, pkce.CodeVerifier, callbackUrl, allowance, ct)
            with { Origin = ConfigService.OriginOf(apiUrl) };

        credentials.SaveTokens(tokens);
        return tokens;
    }

    // ── API key storage ──────────────────────────────────────────────────────

    public void LoginWithApiKey(string rawKey)
    {
        // Format: bax-{keyId}-{signingSecret}
        var parts = rawKey.Split('-', 3);
        if (parts.Length != 3 || parts[0] != "bax")
            throw new ArgumentException("Invalid API key format. Expected: bax-{keyId}-{signingSecret}");

        var stored = new StoredApiKey(
            KeyId: parts[1],
            SigningSecret: parts[2],
            Raw: rawKey,
            // Advisory clients-1 — stored for the server it is being logged in to, and only ever sent there.
            Origin: ConfigService.OriginOf(config.ApiUrl)
        );

        credentials.ClearTokens(); // API key replaces OAuth session
        credentials.SaveApiKey(stored);
    }

    // ── Token refresh ────────────────────────────────────────────────────────

    /// <summary>
    /// Exchanges the stored refresh token for a new token set. Serialised across this process and
    /// every other <c>bella</c> process (#824): with refresh-token rotation a second, concurrent
    /// refresh of the same token ends the login — see <see cref="RefreshCoordinator"/>.
    /// </summary>
    public virtual Task<StoredTokens> RefreshAsync(CancellationToken ct = default) =>
        RefreshCoordinator.Shared.RefreshAsync(
            credentials.LoadTokens,
            ExchangeRefreshTokenAsync,
            credentials.AcquireRefreshLockAsync,
            ct);

    internal async Task<StoredTokens> ExchangeRefreshTokenAsync(StoredTokens existing, CancellationToken ct)
    {
        // Advisory clients-1 — the refresh token goes to the token endpoint the API names, so the API must
        // be the server the login belongs to. A legacy login (no recorded origin) is bound to the machine
        // default here and from now on.
        var apiUrl = config.ApiUrlForStoredCredential(existing.Origin);
        var origin = existing.Origin ?? ConfigService.OriginOf(apiUrl);
        var cacheKey = ConfigService.OriginOf(apiUrl);
        var allowance = new WaitAllowance(); // one budget for the config read, the token POST and the refetch
        var (authConfig, fromCache) = await GetConfigAsync(apiUrl, cacheKey, allowance, ct);
        EnsureSameIssuer(existing, authConfig, cacheKey);

        try
        {
            return await PresentRefreshTokenAsync(existing, authConfig, origin, allowance, ct);
        }
        catch (Exception first) when (first is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // Security (#2265): after ANY failed refresh the cached config is dropped, and fetched once more when it was the cache's, so
            // the next refresh uses what the server says now. The refresh token is NOT presented a second time: the issuer check pins
            // the realm and Keycloak binds a refresh token to the client it was issued to, so another config cannot make a second
            // presentation succeed, and a rotated token presented twice ends the session (#824).
            if (cacheKey is not null)
                configCache.Remove(cacheKey);
            if (fromCache)
                await RefetchAfterFailedRefreshAsync(existing, apiUrl, cacheKey, allowance, ct);
            throw;
        }
    }

    /// <summary>
    /// The "fetch it once more" of a failed refresh on a cached config. A server that now names another issuer still ends in a new login
    /// (<see cref="EnsureSameIssuer"/>); a fetch that fails is ignored, because the refresh's own failure is the news.
    /// </summary>
    private async Task RefetchAfterFailedRefreshAsync(StoredTokens existing, string apiUrl, string? cacheKey, WaitAllowance allowance, CancellationToken ct)
    {
        AuthConfig fresh;
        try
        {
            fresh = await FetchAndCacheAsync(apiUrl, cacheKey, allowance, ct);
        }
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return;
        }
        EnsureSameIssuer(existing, fresh, cacheKey);
    }

    private async Task<StoredTokens> PresentRefreshTokenAsync(StoredTokens existing, AuthConfig authConfig, string? origin, WaitAllowance allowance, CancellationToken ct)
    {
        using var response = await SendWithRetryAsync(
            () => new HttpRequestMessage(HttpMethod.Post, authConfig.GetTokenEndpoint())
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["grant_type"] = "refresh_token",
                    ["client_id"] = authConfig.CliClientId,
                    ["refresh_token"] = existing.RefreshToken
                })
            },
            ThrottledRequest.TokenEndpoint, retryServiceUnavailable: false, allowance, ct);

        // #2002 — the server's refusal of the refresh token, classified EXACTLY (the body is read for its `error` field only and
        // never shown). Keycloak answers an ended session (idle, maximum lifespan, revoked) 400 invalid_grant, and a client it
        // does not accept 401; it never answers 403 here, so a 403 (or any other 4xx) comes from something in front of it and says
        // nothing about the session. 408, 429 and 5xx are an outage or a throttle: they fall through to EnsureSuccessStatusCode.
        var refusal = await ClassifyRefusalAsync(response, authConfig.GetTokenEndpoint(), ct);
        if (refusal is not null)
            throw refusal;

        response.EnsureSuccessStatusCode();

        var tokenResponse = await response.Content.ReadFromJsonAsync<TokenResponse>(JsonOptions, ct)
            ?? throw new InvalidOperationException("Empty token response.");

        var tokens = ToStoredTokens(tokenResponse) with { Origin = origin };
        credentials.SaveTokens(tokens);
        return tokens;
    }

    /// <summary>
    /// Security (#2265): "If the cached issuer differs from the issuer of the stored login, ask for a new login instead of sending the
    /// refresh token anywhere." Called before ANY request that carries the refresh token. The stored login's issuer is the <c>iss</c> of its
    /// access token; it must equal (one trailing slash trimmed) the issuer the config names, which must be the realm URL the token
    /// endpoint hangs from, so the place the token goes to is the place the login came from. A missing or unreadable <c>iss</c> is a
    /// mismatch (fail closed); a server that sends no <c>issuer</c> counts as naming the realm URL. On a mismatch the cache entry is dropped.
    /// </summary>
    private void EnsureSameIssuer(StoredTokens existing, AuthConfig authConfig, string? cacheKey)
    {
        var iss = GetClaim(DecodeJwtPayload(existing.AccessToken), "iss");
        var realmUrl = authConfig.RealmUrl;
        var same = !string.IsNullOrEmpty(iss)
            && string.Equals(iss.EndsWith('/') ? iss[..^1] : iss, realmUrl, StringComparison.Ordinal)
            && string.Equals(authConfig.Issuer ?? realmUrl, realmUrl, StringComparison.Ordinal);
        if (same)
            return;

        if (cacheKey is not null)
            configCache.Remove(cacheKey);
        var host = Uri.TryCreate(authConfig.KeycloakUrl, UriKind.Absolute, out var uri) ? uri.Host : "unknown";
        throw SessionExpiredException.IssuerChanged(host);
    }

    /// <summary>
    /// What a non-success answer from the token endpoint to a refresh means; null when it is not a refusal of the token
    /// (success, 408, 429, 5xx). <c>400 invalid_grant</c> is an expiry; <c>401</c> a client the server does not accept; every
    /// other 4xx (a 400 with another or no readable <c>error</c>, 403, 404, 418 ...) is "refused" and never an expiry.
    /// </summary>
    internal static async Task<SessionExpiredException?> ClassifyRefusalAsync(HttpResponseMessage response, string tokenEndpoint, CancellationToken ct)
    {
        var status = (int)response.StatusCode;
        if (status is < 400 or >= 500 || status is 408 or 429)
            return null;

        if (status == 400 && await ReadOAuthErrorAsync(response, ct) == "invalid_grant")
            return SessionExpiredException.Refused();

        var host = Uri.TryCreate(tokenEndpoint, UriKind.Absolute, out var uri) ? uri.Host : "the-sign-in-server";
        return status == 401
            ? SessionExpiredException.ClientRejected(host)
            : SessionExpiredException.ServerRefused(status, host);
    }

    /// <summary>The OAuth <c>error</c> field of a token-endpoint error body, or null when there is none readable. Nothing else is read or kept.</summary>
    private static async Task<string?> ReadOAuthErrorAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            await using var stream = await response.Content.ReadAsStreamAsync(ct);
            var buffer = new byte[16 * 1024]; // an OAuth error is a few dozen bytes; never buffer what a proxy sends back
            var read = 0;
            int n;
            while (read < buffer.Length && (n = await stream.ReadAsync(buffer.AsMemory(read), ct)) > 0)
                read += n;
            using var doc = JsonDocument.Parse(buffer.AsMemory(0, read));
            return doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("error", out var error)
                && error.ValueKind == JsonValueKind.String
                    ? error.GetString()
                    : null;
        }
        catch (Exception ex) when (ex is JsonException or IOException or InvalidOperationException)
        {
            return null;
        }
    }

    // ── Logout ───────────────────────────────────────────────────────────────

    /// <summary>
    /// Signs out locally: removes the stored login, API key and cached auth config. Never touches the network (see <see cref="RevokeSessionAsync"/>).
    /// </summary>
    public void Logout()
    {
        credentials.ClearTokens();
        credentials.ClearApiKey();
        configCache.Clear();
    }

    /// <summary>
    /// Ends the stored login's session ON THE SERVER: the refresh token is sent to the sign-in server's revocation endpoint (RFC 7009),
    /// which removes the offline session it belongs to, so a copied <c>~/.bella</c> stops working at once instead of living out its
    /// 7 idle / 30 total days. The token goes only to the server the login was obtained from
    /// (<see cref="ConfigService.ApiUrlForStoredCredential"/>), like a refresh. Best effort by design: returns false when there was
    /// nothing to revoke, the server could not be reached or refused, or it no longer names the sign-in server the login came from (nothing is sent then), so the caller can say so, and still removes the local login.
    /// Nothing about the token, the endpoint's body or the exception is kept or shown.
    /// </summary>
    public virtual async Task<bool> RevokeSessionAsync(CancellationToken ct = default)
    {
        var existing = credentials.LoadTokens();
        if (existing is null || string.IsNullOrEmpty(existing.RefreshToken))
            return false;

        try
        {
            var apiUrl = config.ApiUrlForStoredCredential(existing.Origin);
            var (authConfig, _) = await GetConfigAsync(apiUrl, ConfigService.OriginOf(apiUrl), new WaitAllowance(), ct);
            EnsureSameIssuer(existing, authConfig, ConfigService.OriginOf(apiUrl)); // the revoke request carries the refresh token too
            using var body = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = authConfig.CliClientId,
                ["token"] = existing.RefreshToken,
                ["token_type_hint"] = "refresh_token",
            });
            using var response = await http.PostAsync(authConfig.GetRevocationEndpoint(), body, ct);
            return response.IsSuccessStatusCode;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException or JsonException)
        {
            return false;
        }
    }

    // ── Token validation ─────────────────────────────────────────────────────

    public bool IsTokenExpired()
    {
        var tokens = credentials.LoadTokens();
        return tokens is null || tokens.ExpiresAt <= DateTimeOffset.UtcNow.AddSeconds(30);
    }

    public async Task<StoredTokens> EnsureValidTokenAsync(CancellationToken ct = default)
    {
        if (IsTokenExpired())
            return await RefreshAsync(ct);

        return credentials.LoadTokens()!;
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    /// <summary>
    /// What a browser login asks for: the identity scopes and <c>offline_access</c>. The server bounds the <c>bella-cli</c> client's
    /// OFFLINE session to 7 days idle and 30 days in total (Security, 2026-12-02), and only an offline session can run that long:
    /// an ordinary client session is capped by the realm's SSO session (24 h idle, 7 d max), which a client cannot exceed. #1610 had
    /// taken the scope out when the limit was a day; the longer limit needs it back. The refresh token is rotated on every use with
    /// no reuse grace (<see cref="RefreshCoordinator"/> serialises it), a spent token presented again ends the session, and
    /// <see cref="RevokeSessionAsync"/> (<c>bella logout</c>) revokes the offline session on the server, not only the local file.
    /// Scripts and CI never log in: they use an API key or workload identity.
    /// </summary>
    internal const string LoginScope = "openid profile email offline_access";

    internal static string BuildAuthorizationUrl(AuthConfig authConfig, string codeChallenge, string callbackUrl)
    {
        var q = System.Web.HttpUtility.ParseQueryString(string.Empty);
        q["client_id"] = authConfig.CliClientId;
        q["redirect_uri"] = callbackUrl;
        q["response_type"] = "code";
        q["scope"] = LoginScope;
        q["code_challenge"] = codeChallenge;
        q["code_challenge_method"] = "S256";
        return $"{authConfig.GetAuthorizationEndpoint()}?{q}";
    }

    private async Task<StoredTokens> ExchangeCodeAsync(
        AuthConfig authConfig, string code, string codeVerifier, string callbackUrl, WaitAllowance allowance, CancellationToken ct)
    {
        using var response = await SendWithRetryAsync(
            () => new HttpRequestMessage(HttpMethod.Post, authConfig.GetTokenEndpoint())
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["grant_type"] = "authorization_code",
                    ["client_id"] = authConfig.CliClientId,
                    ["code"] = code,
                    ["redirect_uri"] = callbackUrl,
                    ["code_verifier"] = codeVerifier
                })
            },
            ThrottledRequest.TokenEndpoint, retryServiceUnavailable: false, allowance, ct);
        response.EnsureSuccessStatusCode();

        var tokenResponse = await response.Content.ReadFromJsonAsync<TokenResponse>(JsonOptions, ct)
            ?? throw new InvalidOperationException("Empty token response.");

        return ToStoredTokens(tokenResponse);
    }

    private static StoredTokens ToStoredTokens(TokenResponse r)
    {
        var claims = DecodeJwtPayload(r.AccessToken);
        var orgId = GetClaim(claims, "tenant_id");
        var orgName = GetClaim(claims, "tenant_name");
        var orgSlug = GetClaim(claims, "tenant_slug");

        return new StoredTokens(
            AccessToken: r.AccessToken,
            RefreshToken: r.RefreshToken,
            ExpiresAt: DateTimeOffset.UtcNow.AddSeconds(r.ExpiresIn),
            TokenType: r.TokenType,
            OrgId: orgId,
            OrgName: orgName,
            OrgSlug: orgSlug
        );
    }

    internal static Dictionary<string, JsonElement> DecodeJwtPayload(string jwt)
    {
        var parts = jwt.Split('.');
        if (parts.Length < 2) return [];
        var payload = parts[1];
        payload = (payload.Length % 4) switch
        {
            2 => payload + "==",
            3 => payload + "=",
            _ => payload,
        };
        payload = payload.Replace('-', '+').Replace('_', '/');
        try
        {
            var json = Encoding.UTF8.GetString(Convert.FromBase64String(payload));
            return JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(json) ?? [];
        }
        catch { return []; }
    }

    internal static string? GetClaim(Dictionary<string, JsonElement> claims, string key) =>
        claims.TryGetValue(key, out var val) ? val.ToString() : null;

    // ── Response DTOs ────────────────────────────────────────────────────────

    private record AuthConfigResponse(
        [property: JsonPropertyName("keycloakUrl")] string KeycloakUrl,
        [property: JsonPropertyName("realm")] string Realm,
        [property: JsonPropertyName("cliClientId")] string CliClientId,
        [property: JsonPropertyName("issuer")] string? Issuer = null
    );

    private record TokenResponse(
        [property: JsonPropertyName("access_token")] string AccessToken,
        [property: JsonPropertyName("refresh_token")] string RefreshToken,
        [property: JsonPropertyName("expires_in")] int ExpiresIn,
        [property: JsonPropertyName("token_type")] string TokenType
    );
}
