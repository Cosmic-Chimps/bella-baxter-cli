using BellaCli.Infrastructure;
using BellaCli.Services;

namespace BellaBaxter.Cli.Tests.Services;

/// <summary>
/// #2265, Security condition (4): the cached auth config is an owner-only file next to the stored credentials, keyed on the EXACT server
/// origin and never used for another origin, and it is not used past its life.
/// </summary>
public class AuthConfigCacheTests : IDisposable
{
    private const string Origin = "https://a.example";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bella-authcfg-" + Guid.NewGuid().ToString("N"));
    private readonly FakeTime _time = new();

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* best effort */ }
    }

    internal sealed class FakeTime : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 11, 9, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan by) => _now += by;
    }

    private static AuthConfig Config(string keycloak = "https://auth.a.example") =>
        AuthConfig.FromServer(keycloak, "bella-baxter", "bella-cli", keycloak + "/realms/bella-baxter");

    private AuthConfigCache Cache() => new(_dir, _time);

    [Fact]
    public void A_cached_config_is_read_back_for_the_same_origin()
    {
        var cache = Cache();
        cache.Put(Origin, Config());

        var hit = cache.Get(Origin);

        Assert.NotNull(hit);
        Assert.Equal("https://auth.a.example", hit!.KeycloakUrl);
        Assert.Equal("bella-baxter", hit.Realm);
        Assert.Equal("bella-cli", hit.CliClientId);
        Assert.Equal("https://auth.a.example/realms/bella-baxter", hit.Issuer);
    }

    [Fact]
    public void The_file_is_owner_only_atomic_and_in_the_given_directory()
    {
        Cache().Put(Origin, Config());

        var file = Path.Combine(_dir, "auth-config.json");
        Assert.True(File.Exists(file));
        // Written through PrivateFiles.WritePrivateAtomic: a private temporary file renamed into place, none left behind.
        Assert.Empty(Directory.GetFiles(_dir, "*.tmp"));
        Assert.Equal([file], Directory.GetFiles(_dir));
        if (!OperatingSystem.IsWindows())
            Assert.Equal(PrivateFiles.FilePermissions, File.GetUnixFileMode(file));
    }

    [Theory]
    [InlineData("https://A.example")]       // no case folding
    [InlineData("https://a.example:8443")]  // no default-port juggling
    [InlineData("https://a.example:443")]
    [InlineData("http://a.example")]        // no scheme change
    [InlineData("https://b.example")]       // another server
    [InlineData("https://a.example/")]
    public void Another_origin_never_reads_the_entry(string other)
    {
        var cache = Cache();
        cache.Put(Origin, Config());

        Assert.Null(cache.Get(other));
        Assert.NotNull(cache.Get(Origin));
    }

    [Fact]
    public void An_entry_is_used_for_less_than_24_hours_and_not_after()
    {
        var cache = Cache();
        cache.Put(Origin, Config());

        _time.Advance(TimeSpan.FromHours(23) + TimeSpan.FromMinutes(59));
        Assert.NotNull(cache.Get(Origin));

        _time.Advance(TimeSpan.FromMinutes(2));
        Assert.Null(cache.Get(Origin));
    }

    [Fact]
    public void An_entry_dated_in_the_future_is_not_used()
    {
        var cache = Cache();
        _time.Advance(TimeSpan.FromHours(2));
        cache.Put(Origin, Config());

        _time.Advance(TimeSpan.FromHours(-3)); // the clock went back

        Assert.Null(cache.Get(Origin));
    }

    [Theory]
    [InlineData("not json at all")]
    [InlineData("{\"entries\":{\"https://a.example\":{\"keycloakUrl\":42}}}")]
    [InlineData("{\"entries\":{\"https://a.example\":null}}")]
    [InlineData("")]
    public void A_corrupt_file_is_a_miss_and_never_throws(string content)
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, "auth-config.json"), content);

        Assert.Null(Cache().Get(Origin));
        Cache().Put(Origin, Config()); // and it is replaced by the next write
        Assert.NotNull(Cache().Get(Origin));
    }

    [Fact]
    public void Remove_drops_one_origin_and_Clear_deletes_the_file()
    {
        var cache = Cache();
        cache.Put(Origin, Config());
        cache.Put("https://b.example", Config("https://auth.b.example"));

        cache.Remove(Origin);

        Assert.Null(cache.Get(Origin));
        Assert.NotNull(cache.Get("https://b.example"));

        cache.Clear();
        Assert.Null(cache.Get("https://b.example"));
        Assert.False(File.Exists(Path.Combine(_dir, "auth-config.json")));
    }

    [Fact]
    public void A_server_answer_loses_one_trailing_slash_and_nothing_else()
    {
        Assert.Equal("https://Auth.Example/kc", AuthConfig.FromServer("https://Auth.Example/kc/", "r", "c", null).KeycloakUrl);
        Assert.Equal("https://auth.example/", AuthConfig.FromServer("https://auth.example//", "r", "c", null).KeycloakUrl);
        Assert.Equal("https://auth.example/realms/r", AuthConfig.FromServer("https://auth.example/", "r", "c", null).RealmUrl);
    }
}
