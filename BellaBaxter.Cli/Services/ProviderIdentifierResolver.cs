using BellaBaxter.Client.Models;

namespace BellaCli.Services;

/// <summary>What a provider name-or-slug resolved to: one provider, none, or more than one.</summary>
public abstract record ProviderLookup
{
    private ProviderLookup() { }

    /// <summary>Exactly one provider has the identifier as its slug or its name.</summary>
    public sealed record Found(ProviderResponse Provider) : ProviderLookup;

    /// <summary>No provider has the identifier as its slug or its name.</summary>
    public sealed record NotFound : ProviderLookup;

    /// <summary>
    /// Two or more providers have the identifier as their slug or their name (slugs are unique, names are not, so one
    /// provider's name can be another's slug). Nothing is picked: <see cref="Candidates"/> is sorted by slug.
    /// </summary>
    public sealed record Ambiguous(string Identifier, IReadOnlyList<ProviderResponse> Candidates) : ProviderLookup
    {
        /// <summary>The refusal: how many providers match, each as "slug (name)", and what to pass instead.</summary>
        public string Message =>
            $"Provider '{Identifier}' matches {Candidates.Count} providers:\n"
            + string.Join("\n", Candidates.Select(p => $"  {p.Slug} ({p.Name})"))
            + "\nPass the slug or the id of the one you mean.";
    }
}

/// <summary>
/// The one place a provider typed by name or slug is turned into a provider (#2141). A match is a provider whose slug OR
/// name equals the identifier, ignoring case; the list order never decides which one is meant, because
/// <c>providers delete</c> acts on the answer and a name is not unique.
/// </summary>
public static class ProviderIdentifierResolver
{
    public static ProviderLookup Resolve(IEnumerable<ProviderResponse>? providers, string identifier)
    {
        var matches = (providers ?? [])
            .Where(p =>
                string.Equals(p.Slug, identifier, StringComparison.OrdinalIgnoreCase)
                || string.Equals(p.Name, identifier, StringComparison.OrdinalIgnoreCase)
            )
            .OrderBy(p => p.Slug, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return matches.Count switch
        {
            0 => new ProviderLookup.NotFound(),
            1 => new ProviderLookup.Found(matches[0]),
            _ => new ProviderLookup.Ambiguous(identifier, matches),
        };
    }
}
