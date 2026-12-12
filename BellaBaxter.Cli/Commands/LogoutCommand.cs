using BellaCli.Infrastructure;
using BellaCli.Services;
using Spectre.Console;
using Spectre.Console.Cli;

namespace BellaCli.Commands;

public class LogoutSettings : CommandSettings
{
    [CommandOption("--force")]
    public bool Force { get; init; }
}

public class LogoutCommand(AuthService auth, CredentialStore credentials, DekLeaseCache dekCache, IOutputWriter output)
    : AsyncCommand<LogoutSettings>
{
    public override async Task<int> ExecuteAsync(CommandContext context, LogoutSettings settings, CancellationToken ct)
    {
        if (!credentials.IsAuthenticated())
        {
            output.WriteWarning("Not currently logged in.");
            return 0;
        }

        if (!settings.Force && !Console.IsInputRedirected)
        {
            var confirm = AnsiConsole.Confirm("Are you sure you want to log out?");
            if (!confirm)
            {
                output.WriteInfo("Logout cancelled.");
                return 0;
            }
        }

        // End the session on the server first (the refresh token is still on disk), then remove the local login (and the cached auth config) whatever the answer.
        var hadLogin = credentials.LoadTokens() is not null;
        var revoked = await auth.RevokeSessionAsync(ct);
        auth.Logout();
        dekCache.Clear(); // evict all cached DEK leases on logout
        output.WriteSuccess("Logged out successfully.");
        if (hadLogin && !revoked)
            output.WriteWarning("The session was not revoked on the server (the sign-in server could not be reached, refused, or is no longer the one you logged in with); it ends by itself after 7 days without use, or 30 days at most.");
        return 0;
    }
}
