using BellaBaxter.Cli.Tests.Helpers;

namespace BellaBaxter.Cli.Tests.Commands.Providers;

/// <summary>
/// #2141 — the CLI resolves a provider given by NAME or SLUG by reading <c>GET /api/v1/providers</c>. Security's ask:
/// a lookup by name that does not find the provider fails and never resolves to another provider, proved through the
/// real route. Runs the REAL built <c>bella</c> (<see cref="BellaProcess"/>) against a loopback fake API
/// (<see cref="FakeBellaServer"/>) that serves the list, the per-provider detail and the delete, and records EVERY
/// request, so each test asserts both what the command did and which provider routes it never touched.
/// </summary>
/// <remarks>
/// <para>The list holds twelve providers, one more than the old page of ten, so "the wanted one is on the second
/// page" is a real case. Slugs are unique per tenant, names are not.</para>
/// <para>Zone: critical (<c>providers delete</c> destroys a provider; Security reviews). A GUID identifier goes straight to
/// <c>GET /api/v1/providers/{id}</c> and is not part of this class.</para>
/// </remarks>
public class ProviderLookupByNameTests
{
    /// <summary>A dummy key (not a real credential); the signing secret must be hex for the HMAC handler.</summary>
    private const string DummyKey =
        "bax-0123456789abcdef0123456789abcdef-00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    private const string Env = "/api/v1/projects/sandbox/environments/dev";

    private sealed record Prov(string Id, string Name, string Slug, string Type = "Vault");

    private static string IdOf(int n) => $"6f1c2a52-8a0e-4d63-9a43-{n:D12}";

    /// <summary>Twelve providers, <c>provider-01</c> … <c>provider-12</c>, named "Provider 01" … "Provider 12".</summary>
    private static List<Prov> Twelve() =>
        [.. Enumerable.Range(1, 12).Select(n => new Prov(IdOf(n), $"Provider {n:D2}", $"provider-{n:D2}"))];

    private static string Json(Prov p) =>
        $$"""{"id":"{{p.Id}}","name":"{{p.Name}}","slug":"{{p.Slug}}","type":"{{p.Type}}","status":"Active"}""";

    private static string Json(IEnumerable<Prov> providers) => "[" + string.Join(",", providers.Select(Json)) + "]";

    /// <summary>The route table of the real provider routes: the list, one detail per provider, one delete per provider.</summary>
    private static FakeBellaServer Serve(IReadOnlyList<Prov> providers)
    {
        var server = FakeBellaServer.WithSandboxDev().On("GET", "/api/v1/providers", Json(providers));
        foreach (var p in providers)
        {
            server.On("GET", $"/api/v1/providers/{p.Id}", Json(p));
            server.On("DELETE", $"/api/v1/providers/{p.Id}", """{"success":true,"message":"ok"}""");
        }
        return server;
    }

    private static Dictionary<string, string> BellaEnvironment(FakeBellaServer server) => new()
    {
        ["BELLA_BAXTER_URL"] = server.Url,
        ["BELLA_BAXTER_API_KEY"] = DummyKey,
    };

    /// <summary>Every request to a single provider's route, <c>/api/v1/providers/{id}</c> (the list route has no id).</summary>
    private static List<FakeBellaServer.RecordedRequest> ProviderRoutes(FakeBellaServer server) =>
        [.. server.Requests.Where(r => r.Path.StartsWith("/api/v1/providers/", StringComparison.Ordinal))];

    private static async Task<(int Exit, string Said)> RunBella(FakeBellaServer server, params string[] args)
    {
        using var bella = new BellaProcess();
        var (exit, stdout, stderr) = await bella.RunAsync(BellaEnvironment(server), args);
        return (exit, BellaProcess.Said(stdout, stderr));
    }

    private static async Task<(int Exit, string Said)> RunBellaInWorkDir(
        FakeBellaServer server, Func<string, string[]> args)
    {
        using var bella = new BellaProcess();
        var (exit, stdout, stderr) = await bella.RunAsync(BellaEnvironment(server), args(bella.WorkDir));
        return (exit, BellaProcess.Said(stdout, stderr));
    }

    // ── a name or slug that matches nothing ─────────────────────────────────────────────────────────

    /// <summary>#2141 — <c>providers get</c> of an identifier no provider has: exit 1, "not found", no per-provider request.</summary>
    [Theory]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    [InlineData("no-such-provider")]
    [InlineData("No Such Provider")]
    public async Task Get_of_an_unknown_name_fails_not_found_and_reads_no_provider(string identifier)
    {
        using var server = Serve(Twelve());

        var (exit, said) = await RunBella(server, "providers", "get", identifier);

        Assert.Equal(1, exit);
        Assert.Contains("not found", said, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(ProviderRoutes(server));
        Assert.Equal(1, server.CountOf("GET", "/api/v1/providers"));
    }

    /// <summary>#2141 — <c>providers delete</c> of an identifier no provider has: exit 1, "not found", no DELETE and no detail read.</summary>
    [Theory]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    [InlineData("no-such-provider")]
    [InlineData("No Such Provider")]
    public async Task Delete_of_an_unknown_name_fails_not_found_and_deletes_nothing(string identifier)
    {
        using var server = Serve(Twelve());

        var (exit, said) = await RunBella(server, "providers", "delete", identifier, "--force");

        Assert.Equal(1, exit);
        Assert.Contains("not found", said, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(ProviderRoutes(server));
        Assert.DoesNotContain(server.Requests, r => r.Method == "DELETE");
    }

    /// <summary>#2141 — <c>certs import --provider</c> of an unknown source: exit 1, "was not found", no per-provider request.</summary>
    [Fact]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    public async Task Certs_import_of_an_unknown_source_fails_not_found_and_reads_no_provider()
    {
        using var server = Serve(Twelve());

        var (exit, said) = await RunBellaInWorkDir(server, dir =>
            ["certs", "import", "--dir", dir, "--provider", "no-such-provider", "-p", "sandbox", "-e", "dev"]);

        Assert.Equal(1, exit);
        Assert.Contains("not found", said, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(ProviderRoutes(server));
    }

    /// <summary>#2141 — <c>environments add-provider --provider</c> of an unknown provider: exit 1, "not found", nothing assigned.</summary>
    [Fact]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    public async Task Add_provider_of_an_unknown_name_fails_not_found_and_assigns_nothing()
    {
        using var server = Serve(Twelve());

        var (exit, said) = await RunBella(server,
            "environments", "add-provider", "dev", "-p", "sandbox", "--provider", "no-such-provider");

        Assert.Equal(1, exit);
        Assert.Contains("not found", said, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(server.Requests, r => r.Method == "POST" && r.Path.EndsWith("/providers", StringComparison.Ordinal));
        Assert.Empty(ProviderRoutes(server));
    }

    // ── the wanted provider is the twelfth, beyond the old page of ten ──────────────────────────────

    /// <summary>#2141 — the twelfth provider is found by its name or its slug, and <c>providers get</c> reads exactly its detail route.</summary>
    [Theory]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    [InlineData("Provider 12")]
    [InlineData("provider-12")]
    public async Task Get_finds_the_twelfth_provider_and_reads_only_its_detail(string identifier)
    {
        using var server = Serve(Twelve());

        var (exit, said) = await RunBella(server, "providers", "get", identifier);

        Assert.Equal(0, exit);
        Assert.Contains(IdOf(12), said, StringComparison.Ordinal);
        var read = Assert.Single(ProviderRoutes(server));
        Assert.Equal(("GET", $"/api/v1/providers/{IdOf(12)}"), (read.Method, read.Path));
    }

    /// <summary>#2141 — the twelfth provider is found by its name or its slug, and <c>providers delete</c> deletes exactly that id.</summary>
    [Theory]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    [InlineData("Provider 12")]
    [InlineData("provider-12")]
    public async Task Delete_finds_the_twelfth_provider_and_deletes_only_that_one(string identifier)
    {
        using var server = Serve(Twelve());

        var (exit, said) = await RunBella(server, "providers", "delete", identifier, "--force");

        Assert.Equal(0, exit);
        Assert.Contains("deleted", said, StringComparison.OrdinalIgnoreCase);
        var deleted = Assert.Single(ProviderRoutes(server));
        Assert.Equal(("DELETE", $"/api/v1/providers/{IdOf(12)}"), (deleted.Method, deleted.Path));
    }

    /// <summary>
    /// #2141 — <c>certs import --provider</c> finds the twelfth provider by name and reads exactly its detail (that
    /// provider is a Vault, so the source gate then refuses it: the proof is which id the detail read named).
    /// </summary>
    [Fact]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    public async Task Certs_import_finds_the_twelfth_provider_and_reads_only_its_detail()
    {
        using var server = Serve(Twelve());

        var (exit, said) = await RunBellaInWorkDir(server, dir =>
            ["certs", "import", "--dir", dir, "--provider", "Provider 12", "-p", "sandbox", "-e", "dev"]);

        Assert.Equal(1, exit); // refused by the source gate, after the lookup
        Assert.DoesNotContain("not found", said, StringComparison.OrdinalIgnoreCase);
        var read = Assert.Single(ProviderRoutes(server));
        Assert.Equal(("GET", $"/api/v1/providers/{IdOf(12)}"), (read.Method, read.Path));
    }

    /// <summary>#2141 — <c>environments add-provider --provider</c> finds the twelfth provider by name and assigns it.</summary>
    [Fact]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    public async Task Add_provider_finds_the_twelfth_provider_and_assigns_it()
    {
        using var server = Serve(Twelve());
        server.On("POST", $"{Env}/providers", """{"success":true,"message":"ok"}""");

        var (exit, said) = await RunBella(server,
            "environments", "add-provider", "dev", "-p", "sandbox", "--provider", "Provider 12");

        Assert.Equal(0, exit);
        Assert.Contains("Provider 12", said, StringComparison.Ordinal);
        Assert.Equal(1, server.CountOf("POST", $"{Env}/providers"));
        Assert.Empty(ProviderRoutes(server));
    }

    // ── an identifier that matches more than one provider ───────────────────────────────────────────
    // Slugs are unique per tenant, names are not; a rename keeps the slug. So "staging" can be the slug of one provider
    // and the name of another, or the name of two. The lookup must refuse, never pick by list order.

    private static readonly Prov Renamed = new(IdOf(101), "Staging", "staging-q1w2");
    private static readonly Prov Billing = new(IdOf(102), "Billing", "staging");
    private static readonly Prov SecondStaging = new(IdOf(103), "Staging", "staging");
    private static readonly Prov Unique = new(IdOf(104), "Unique", "unique-slug");

    /// <summary>The refusal names how many providers match and each one as "slug (name)", so the user can pick the slug.</summary>
    private static void AssertAmbiguousRefusal(string said, string identifier, params string[] candidates)
    {
        Assert.Contains($"'{identifier}' matches {candidates.Length} providers", said, StringComparison.Ordinal);
        foreach (var candidate in candidates)
            Assert.Contains(candidate, said, StringComparison.Ordinal);
        Assert.Contains("slug or the id", said, StringComparison.Ordinal);
    }

    /// <summary>
    /// #2141 — "staging" is the slug of Billing and the name of the provider whose slug is "staging-q1w2". <c>providers get</c>
    /// refuses in either list order and reads no provider detail.
    /// </summary>
    [Theory]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Get_of_a_name_that_is_another_providers_slug_is_refused_in_either_list_order(bool billingFirst)
    {
        using var server = Serve(billingFirst ? [Billing, Renamed] : [Renamed, Billing]);

        var (exit, said) = await RunBella(server, "providers", "get", "staging");

        Assert.Equal(1, exit);
        AssertAmbiguousRefusal(said, "staging", "staging (Billing)", "staging-q1w2 (Staging)");
        Assert.Empty(ProviderRoutes(server));
    }

    /// <summary>
    /// #2141 — the same identifier on <c>providers delete</c>: refused in either list order, and NO provider is deleted
    /// (before the fix the first in the list was deleted).
    /// </summary>
    [Theory]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Delete_of_a_name_that_is_another_providers_slug_is_refused_in_either_list_order(bool billingFirst)
    {
        using var server = Serve(billingFirst ? [Billing, Renamed] : [Renamed, Billing]);

        var (exit, said) = await RunBella(server, "providers", "delete", "staging", "--force");

        Assert.Equal(1, exit);
        AssertAmbiguousRefusal(said, "staging", "staging (Billing)", "staging-q1w2 (Staging)");
        Assert.DoesNotContain(server.Requests, r => r.Method == "DELETE");
        Assert.Empty(ProviderRoutes(server));
    }

    /// <summary>#2141 — two providers both named "Staging" (slugs "staging" and "staging-q1w2"): <c>providers delete Staging</c> is refused.</summary>
    [Theory]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Delete_of_a_name_two_providers_share_is_refused(bool secondFirst)
    {
        var otherStaging = Renamed;
        using var server = Serve(secondFirst ? [otherStaging, SecondStaging] : [SecondStaging, otherStaging]);

        var (exit, said) = await RunBella(server, "providers", "delete", "Staging", "--force");

        Assert.Equal(1, exit);
        AssertAmbiguousRefusal(said, "Staging", "staging (Staging)", "staging-q1w2 (Staging)");
        Assert.DoesNotContain(server.Requests, r => r.Method == "DELETE");
        Assert.Empty(ProviderRoutes(server));
    }

    /// <summary>#2141 — two providers named "Staging": <c>providers get Staging</c> is refused and reads no detail.</summary>
    [Fact]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    public async Task Get_of_a_name_two_providers_share_is_refused()
    {
        using var server = Serve([SecondStaging, Renamed]);

        var (exit, said) = await RunBella(server, "providers", "get", "Staging");

        Assert.Equal(1, exit);
        AssertAmbiguousRefusal(said, "Staging", "staging (Staging)", "staging-q1w2 (Staging)");
        Assert.Empty(ProviderRoutes(server));
    }

    /// <summary>#2141 — <c>certs import --provider staging</c> with an ambiguous identifier is refused before any provider detail is read.</summary>
    [Fact]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    public async Task Certs_import_of_an_ambiguous_source_is_refused_and_reads_no_provider()
    {
        using var server = Serve([Renamed, Billing]);

        var (exit, said) = await RunBellaInWorkDir(server, dir =>
            ["certs", "import", "--dir", dir, "--provider", "staging", "-p", "sandbox", "-e", "dev"]);

        Assert.Equal(1, exit);
        AssertAmbiguousRefusal(said, "staging", "staging (Billing)", "staging-q1w2 (Staging)");
        Assert.Empty(ProviderRoutes(server));
    }

    /// <summary>#2141 — <c>environments add-provider --provider staging</c> with an ambiguous identifier assigns nothing.</summary>
    [Fact]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    public async Task Add_provider_of_an_ambiguous_name_is_refused_and_assigns_nothing()
    {
        using var server = Serve([Renamed, Billing]);
        server.On("POST", $"{Env}/providers", """{"success":true,"message":"ok"}""");

        var (exit, said) = await RunBella(server,
            "environments", "add-provider", "dev", "-p", "sandbox", "--provider", "staging");

        Assert.Equal(1, exit);
        AssertAmbiguousRefusal(said, "staging", "staging (Billing)", "staging-q1w2 (Staging)");
        Assert.Equal(0, server.CountOf("POST", $"{Env}/providers"));
    }

    /// <summary>
    /// #2141 — guard: a slug no other provider has as its name or slug still resolves, next to the ambiguous ones, and
    /// <c>providers get</c> reads exactly that provider.
    /// </summary>
    [Fact]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    public async Task A_slug_no_other_provider_shares_still_resolves()
    {
        using var server = Serve([Renamed, Billing, Unique]);

        var (exit, said) = await RunBella(server, "providers", "get", "unique-slug");

        Assert.Equal(0, exit);
        Assert.Contains(Unique.Id, said, StringComparison.Ordinal);
        var read = Assert.Single(ProviderRoutes(server));
        Assert.Equal(("GET", $"/api/v1/providers/{Unique.Id}"), (read.Method, read.Path));
    }

    /// <summary>#2141 — guard: a slug no other provider shares is deleted by <c>providers delete</c>, and only that provider.</summary>
    [Fact]
    [Trait("Issue", "2141")]
    [Trait("Zone", "critical")]
    public async Task Delete_of_a_slug_no_other_provider_shares_deletes_that_provider()
    {
        using var server = Serve([Renamed, Billing, Unique]);

        var (exit, _) = await RunBella(server, "providers", "delete", "unique-slug", "--force");

        Assert.Equal(0, exit);
        var deleted = Assert.Single(ProviderRoutes(server));
        Assert.Equal(("DELETE", $"/api/v1/providers/{Unique.Id}"), (deleted.Method, deleted.Path));
    }
}
