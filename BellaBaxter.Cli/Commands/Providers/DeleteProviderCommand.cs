using BellaBaxter.Client;
using BellaCli.Infrastructure;
using BellaCli.Services;
using Spectre.Console;
using Spectre.Console.Cli;

namespace BellaCli.Commands.Providers;

public class DeleteProviderSettings : CommandSettings
{
    [CommandArgument(0, "<slug-or-id>")]
    public string Id { get; init; } = "";

    [CommandOption("-f|--force")]
    public bool Force { get; init; }

    [CommandOption("--json")]
    public bool Json { get; init; }
}

public class DeleteProviderCommand(BellaClientProvider provider, IOutputWriter output)
    : AsyncCommand<DeleteProviderSettings>
{
    public override async Task<int> ExecuteAsync(CommandContext context, DeleteProviderSettings settings, CancellationToken ct)
    {
        provider.ApplyOutputModeOverrides(settings.Json);

        BellaClient client;
        try { client = provider.CreateClient(); }
        catch (InvalidOperationException)
        {
            output.WriteError("Not logged in. Run 'bella login' first.");
            return 1;
        }

        if (!settings.Force)
        {
            if (!Interactivity.IsInteractive(output))
            {
                output.WriteError("Use --force to delete without confirmation.");
                return 1;
            }
            var confirm = AnsiConsole.Confirm($"Delete provider [bold]{settings.Id}[/]?", defaultValue: false);
            if (!confirm)
            {
                output.WriteInfo("Cancelled.");
                return 0;
            }
        }

        try
        {
            Guid providerId;
            if (Guid.TryParse(settings.Id, out var directId))
            {
                providerId = directId;
            }
            else
            {
                // Resolve slug or name → GUID via list
                var all = await client.Api.V1.Providers.GetAsync(cancellationToken: ct);
                var lookup = ProviderIdentifierResolver.Resolve(all, settings.Id);
                if (lookup is ProviderLookup.Ambiguous many)
                {
                    output.WriteError(many.Message);
                    return 1;
                }
                if (lookup is not ProviderLookup.Found { Provider.Id: string matchIdStr }
                    || !Guid.TryParse(matchIdStr, out var resolvedId))
                {
                    output.WriteError($"Provider '{settings.Id}' not found.");
                    return 1;
                }
                providerId = resolvedId;
            }

            await output.StatusAsync(
"Deleting provider...",
async () =>
            {
                await client.Api.V1.Providers[providerId].DeleteAsync(cancellationToken: ct);
            });

            output.WriteSuccess($"Provider '{settings.Id}' deleted.");
            return 0;
        }
        catch (Exception ex)
        {
            output.WriteError($"Failed to delete provider: {ex.Message}");
            return 1;
        }
    }
}
