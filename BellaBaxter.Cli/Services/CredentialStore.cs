using BellaCli.Infrastructure;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using System.Text.Json;

namespace BellaCli.Services;

public record StoredTokens(
    string AccessToken,
    string RefreshToken,
    DateTimeOffset ExpiresAt,
    string TokenType = "Bearer",
    string? OrgId = null,
    string? OrgName = null,
    string? OrgSlug = null,
    // Advisory clients-1 — the origin of the server these tokens were obtained from. Null for a login
    // stored before origins were recorded (see ConfigService.ApiUrlForStoredCredential).
    string? Origin = null
);

public record StoredApiKey(
    string KeyId,
    string SigningSecret,
    string Raw,  // full "bax-{keyId}-{signingSecret}" string
    // Advisory clients-1 — the origin of the server the key was stored for (null: stored before origins
    // were recorded, or supplied by the environment).
    string? Origin = null
)
{
    /// <summary>
    /// Advisory clients-1 — supplied by <c>BELLA_BAXTER_API_KEY</c>/<c>BELLA_API_KEY</c> rather than read
    /// from the credential file. Never persisted.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool FromEnvironment { get; init; }

    /// <summary>
    /// The identifier the console's API Keys listing shows: <c>bax-</c> + the first 8 hex chars of
    /// the key id (the server's <c>KeyPrefix</c>). <c>KeyId</c> alone is the full 32-hex id, which
    /// appears nowhere in the UI — an operator comparing the two saw no match.
    /// </summary>
    public string KeyPrefix => KeyId.Length >= 8 ? $"bax-{KeyId[..8]}" : $"bax-{KeyId}";
}

public class CredentialStore
{
    private static readonly string ConfigDir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config", "bella-cli");

    /// <summary>The credential directory (<c>~/.config/bella-cli</c>), where the auth-config cache lives beside <c>tokens.json</c>.</summary>
    internal static string StateDirectory => ConfigDir;

    private static readonly string KeysDir = Path.Combine(ConfigDir, "keys");
    private static readonly string TokensFile = Path.Combine(ConfigDir, "tokens.json");
    private static readonly string ApiKeyFile = Path.Combine(ConfigDir, "apikey.json");
    private static readonly string RefreshLockFile = Path.Combine(ConfigDir, "tokens.lock");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    private readonly IDataProtector _protector;

    public CredentialStore()
    {
        PrivateFiles.EnsurePrivateDirectory(ConfigDir);
        // Created by us, owner-only, BEFORE DataProtection creates it with the process umask —
        // the key ring here is plaintext XML on Linux and macOS (no ProtectKeysWith* is
        // configured), so it is exactly as sensitive as the credentials it protects.
        PrivateFiles.EnsurePrivateDirectory(KeysDir);
        CredentialDirectory.TightenOnce(ConfigDir);

        var services = new ServiceCollection();
        services.AddDataProtection()
            .PersistKeysToFileSystem(new DirectoryInfo(KeysDir))
            .SetApplicationName("bella-cli");

        var provider = services.BuildServiceProvider().GetRequiredService<IDataProtectionProvider>();
        _protector = provider.CreateProtector("bella-cli.credentials.v1");
    }

    // ── OAuth2 tokens ────────────────────────────────────────────────────────

    public virtual void SaveTokens(StoredTokens tokens)
    {
        var json = JsonSerializer.Serialize(tokens, JsonOptions);
        var encrypted = _protector.Protect(json);
        // Atomic (#2002): every command start reads this file without the refresh lock, so a refresh that rewrites it in place
        // handed a second `bella` an unreadable file, i.e. "no stored login", while the first one succeeded.
        PrivateFiles.WritePrivateAtomic(TokensFile, encrypted);
    }

    public virtual StoredTokens? LoadTokens()
    {
        if (!File.Exists(TokensFile)) return null;
        try
        {
            var encrypted = File.ReadAllText(TokensFile);
            var json = _protector.Unprotect(encrypted);
            return JsonSerializer.Deserialize<StoredTokens>(json, JsonOptions);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// #824 — an exclusive lock on the credential directory that every <c>bella</c> process honours,
    /// held around a token refresh (see <see cref="RefreshCoordinator"/>). .NET enforces
    /// <see cref="FileShare.None"/> between processes with an OS lock on Unix and Windows alike, so a
    /// second process's open fails until the first disposes the stream.
    /// </summary>
    public Task<IDisposable> AcquireRefreshLockAsync(CancellationToken ct) =>
        AcquireExclusiveLockAsync(RefreshLockFile, TimeSpan.FromSeconds(30), ct);

    internal static async Task<IDisposable> AcquireExclusiveLockAsync(string path, TimeSpan timeout, CancellationToken ct)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (true)
        {
            try
            {
                return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) when (DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(100, ct);
            }
        }
    }

    public virtual void ClearTokens()
    {
        if (File.Exists(TokensFile))
            File.Delete(TokensFile);
    }

    // ── API keys ─────────────────────────────────────────────────────────────

    public void SaveApiKey(StoredApiKey key)
    {
        var json = JsonSerializer.Serialize(key, JsonOptions);
        var encrypted = _protector.Protect(json);
        PrivateFiles.WritePrivate(ApiKeyFile, encrypted);
    }

    public virtual StoredApiKey? LoadApiKey()
    {
        // Env var takes priority — allows CI/CD to inject the key without touching the credential file.
        // BELLA_BAXTER_API_KEY is canonical; BELLA_API_KEY is the legacy alias.
        var envKey = Environment.GetEnvironmentVariable("BELLA_BAXTER_API_KEY")
                  ?? Environment.GetEnvironmentVariable("BELLA_API_KEY");
        if (!string.IsNullOrWhiteSpace(envKey))
        {
            // Parse "bax-{keyId32hex}-{signingSecret}" — best-effort, raw is always the full token
            var parts = envKey.Split('-', 3);
            var keyId = parts.Length == 3 ? $"{parts[0]}-{parts[1]}" : envKey;
            var signingSecret = parts.Length == 3 ? parts[2] : string.Empty;
            return new StoredApiKey(KeyId: keyId, SigningSecret: signingSecret, Raw: envKey) { FromEnvironment = true };
        }

        return LoadStoredApiKey();
    }

    /// <summary>The key <c>bella login --api-key</c> stored, ignoring any key the environment supplies.</summary>
    private StoredApiKey? LoadStoredApiKey()
    {
        if (!File.Exists(ApiKeyFile)) return null;
        try
        {
            var encrypted = File.ReadAllText(ApiKeyFile);
            var json = _protector.Unprotect(encrypted);
            return JsonSerializer.Deserialize<StoredApiKey>(json, JsonOptions);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// The origins the STORED credentials are bound to (advisory clients-1): where the user logged in.
    /// An origin listed here was reached on the user's own choice, so a <c>.bella</c> naming it asks
    /// nothing new (see <c>ConfigService.IsKnownOrigin</c>). A legacy credential with no recorded origin
    /// contributes nothing, and neither does a key from the environment.
    /// </summary>
    public IReadOnlyList<string> StoredOrigins() =>
        new[] { LoadTokens()?.Origin, LoadStoredApiKey()?.Origin }
            .Where(o => !string.IsNullOrEmpty(o))
            .Select(o => o!)
            .ToList();

    public virtual void ClearApiKey()
    {
        if (File.Exists(ApiKeyFile))
            File.Delete(ApiKeyFile);
    }

    // ── Auth type detection ──────────────────────────────────────────────────

    public bool HasOAuthTokens() => LoadTokens() is not null;
    public bool HasApiKey() => LoadApiKey() is not null;
    public bool IsAuthenticated() => HasOAuthTokens() || HasApiKey();

    /// <summary>Returns true when the stored credentials are a baxter-opaque-token (API key),
    /// which should default the CLI to JSON output mode.</summary>
    public bool IsApiKeyMode() => HasApiKey() && !HasOAuthTokens();
}
