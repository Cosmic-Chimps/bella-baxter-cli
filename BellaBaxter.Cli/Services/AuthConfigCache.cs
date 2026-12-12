using System.Text.Json;
using System.Text.Json.Serialization;
using BellaCli.Infrastructure;

namespace BellaCli.Services;

/// <summary>
/// The answer of <c>GET /api/v1/auth/config</c>, kept in <c>auth-config.json</c> beside <c>tokens.json</c> so a refresh does not ask the
/// server again (#2265: the route is limited per client address, and a refresh asked it every time).
///
/// <para>Security's condition (4), verbatim: "For the CLI cache in #2265: an owner-only file next to the stored credentials, keyed on the exact server origin and never used for another origin. Drop it and fetch it once more after any failed refresh. If the cached issuer differs from the issuer of the stored login, ask for a new login instead of sending the refresh token anywhere. Honour Retry-After within a bound, as the issue proposes."
/// This class is the file, the key and the drop: an owner-only file (<see cref="PrivateFiles.WritePrivateAtomic"/>) next to the stored
/// credentials; entries keyed on the EXACT origin string (<see cref="ConfigService.OriginOf"/>, compared ordinal: no case folding, no
/// default-port juggling, no scheme change) and never read for another one; <see cref="Remove"/> for the drop, which the caller does after a failed refresh. The issuer check, and the Retry-After bound, are in
/// <see cref="AuthService"/>, and it is what guards the content, which is public: it compares the stored login's <c>iss</c>, read from the
/// encrypted <c>tokens.json</c>, with the issuer an entry names.</para>
///
/// <para><b>Why <see cref="Lifetime"/> is 24 hours.</b> A refresh happens about once per 15-minute access-token life and is serialised
/// across processes by <see cref="RefreshCoordinator"/>, so the server's <c>Cache-Control: max-age=300</c> would almost never be a hit. A
/// stale entry is handled by dropping it after any failed refresh (and fetching once more), so a long life costs one extra request
/// there, not a wrong answer. The 24 hours is our judgement; it is not in Security's text.</para>
///
/// <para>Corrupt or unreadable content is a miss, never an error. Two processes writing at once are last-writer-wins: the file is a
/// cache, so a lost entry is one more request.</para>
/// </summary>
public sealed class AuthConfigCache(string directory, TimeProvider time)
{
    /// <summary>How long an entry is used.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);

    private const string FileName = "auth-config.json";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private string FilePath => Path.Combine(directory, FileName);

    /// <summary>The config cached for exactly this origin and younger than <see cref="Lifetime"/>; null otherwise.</summary>
    public AuthConfig? Get(string origin)
    {
        if (!ReadAll().TryGetValue(origin, out var entry) || !IsUsable(entry, time.GetUtcNow()))
            return null;
        return new AuthConfig(entry.KeycloakUrl!, entry.Realm!, entry.CliClientId!, entry.Issuer);
    }

    public void Put(string origin, AuthConfig authConfig)
    {
        var now = time.GetUtcNow();
        var entries = ReadAll();
        foreach (var (key, entry) in entries.ToList())
        {
            if (!IsUsable(entry, now))
                entries.Remove(key); // keeps the file from growing with servers that are no longer used
        }
        entries[origin] = new Entry(authConfig.KeycloakUrl, authConfig.Realm, authConfig.CliClientId, authConfig.Issuer, now);
        Write(entries);
    }

    public void Remove(string origin)
    {
        var entries = ReadAll();
        if (!entries.Remove(origin))
            return;
        if (entries.Count == 0)
            Clear();
        else
            Write(entries);
    }

    /// <summary>Deletes the file (a logout).</summary>
    public void Clear()
    {
        try { File.Delete(FilePath); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* best effort: it is only a cache */ }
    }

    private static bool IsUsable(Entry entry, DateTimeOffset now) =>
        entry.KeycloakUrl is not null && entry.Realm is not null && entry.CliClientId is not null
        && entry.FetchedAt <= now && now - entry.FetchedAt < Lifetime;

    private Dictionary<string, Entry> ReadAll()
    {
        try
        {
            if (!File.Exists(FilePath))
                return new Dictionary<string, Entry>(StringComparer.Ordinal);
            var file = JsonSerializer.Deserialize<CacheFile>(File.ReadAllText(FilePath), JsonOptions);
            return file?.Entries is null
                ? new Dictionary<string, Entry>(StringComparer.Ordinal)
                : new Dictionary<string, Entry>(file.Entries.Where(e => e.Value is not null), StringComparer.Ordinal);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            return new Dictionary<string, Entry>(StringComparer.Ordinal);
        }
    }

    private void Write(Dictionary<string, Entry> entries)
    {
        try
        {
            PrivateFiles.EnsurePrivateDirectory(directory);
            PrivateFiles.WritePrivateAtomic(FilePath, JsonSerializer.Serialize(new CacheFile(entries), JsonOptions));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // A cache that cannot be written costs the next run one request; it never fails the command.
        }
    }

    private sealed record CacheFile(Dictionary<string, Entry>? Entries);

    private sealed record Entry(string? KeycloakUrl, string? Realm, string? CliClientId, string? Issuer, DateTimeOffset FetchedAt);
}
