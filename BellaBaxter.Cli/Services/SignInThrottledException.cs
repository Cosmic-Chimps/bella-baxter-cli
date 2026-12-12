using System.Net;

namespace BellaCli.Services;

/// <summary>Which request of the sign-in path the server throttled (#2265): the reported 429 must say which one it was.</summary>
public enum ThrottledRequest
{
    /// <summary><c>GET {api}/api/v1/auth/config</c>, answered by the Bella API.</summary>
    SignInConfiguration,

    /// <summary>The <c>POST</c> to the identity provider's token endpoint (a refresh or the code exchange).</summary>
    TokenEndpoint,
}

/// <summary>
/// The server answered 429 to a request of the sign-in path and the bounded <c>Retry-After</c> wait (see
/// <see cref="AuthService"/>) did not get past it: the wait would not fit in the budget, there was none to read, or the attempts ran out.
///
/// <para>Derives from <see cref="HttpRequestException"/> with <see cref="HttpRequestException.StatusCode"/> 429 on purpose: it is a throttle,
/// never an expiry (see <c>docs/agents/cli.md</c>: 408/429/5xx stay an <see cref="HttpRequestException"/>), so nothing that tells
/// "the credential is dead" from "the server is busy" takes it for the first. The stored login is never touched. The message names the
/// REQUEST that was refused and its HOST only: no path, query, token or body, and never the framework's "Response status code ..." text.</para>
/// </summary>
public sealed class SignInThrottledException : HttpRequestException
{
    public SignInThrottledException(ThrottledRequest request, string host, TimeSpan? retryAfter)
        : base(Describe(request, host, retryAfter), inner: null, HttpStatusCode.TooManyRequests)
    {
        Request = request;
        Host = host;
        RetryAfter = retryAfter;
    }

    /// <summary>Which request was refused.</summary>
    public ThrottledRequest Request { get; }

    /// <summary>The host of the refused request (no path, no query).</summary>
    public string Host { get; }

    /// <summary>What the server's <c>Retry-After</c> asked for, when it sent a usable one.</summary>
    public TimeSpan? RetryAfter { get; }

    internal static string Describe(ThrottledRequest request, string host, TimeSpan? retryAfter)
    {
        var what = request == ThrottledRequest.SignInConfiguration
            ? $"The Bella API's sign-in configuration ({host})"
            : $"The identity provider's token endpoint ({host})";
        var when = retryAfter is { } wait
            ? $"Try again in {(long)Math.Ceiling(wait.TotalSeconds)} seconds."
            : "Try again later.";
        return $"{what} is throttling requests (HTTP 429). {when}";
    }
}
