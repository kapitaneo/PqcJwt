// PqcJwt: JWT signed with post-quantum ML-DSA vs classic RS256 / ES256.
// Goal: see what breaks in a real token format when signatures get 5-50x bigger.
//
// Run:   dotnet run
// Open:  http://localhost:5000/compare

using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

const string CookieName = "access_token";
const string IssuedAlgCookie = "issued_alg"; // small helper cookie: which alg we tried to store last
const int BrowserCookieLimit = 4096;          // browsers drop cookies whose name + value exceed ~4096 bytes
const int ProxyHeaderLimit = 8192;            // nginx default for a single header line (large_client_header_buffers 4 8k)

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton<SignerRegistry>();
var app = builder.Build();

// Index: what is available on this machine.
app.MapGet("/", (SignerRegistry registry) => Results.Ok(new
{
    mlDsaSupported = MLDsa.IsSupported,
    algorithms = registry.Names,
    endpoints = new[]
    {
        "GET /compare        sizes and timings for every algorithm (start here)",
        "GET /token/{alg}    issue a token, e.g. /token/ML-DSA-65",
        "GET /cookie/{alg}   store a token in a cookie, then open /whoami",
        "GET /whoami         validate the token from 'Authorization: Bearer' or the cookie",
    },
}));

// Experiment 1: what does each algorithm cost in bytes and time?
app.MapGet("/compare", (SignerRegistry registry) =>
{
    var results = registry.All.Select(signer =>
    {
        string token = Jwt.Create(signer, DemoClaims.Create());
        byte[] signingInput = Encoding.ASCII.GetBytes(token[..token.LastIndexOf('.')]);
        byte[] signature = signer.Sign(signingInput);

        return new
        {
            alg = signer.Alg,
            publicKeyBytes = signer.PublicKeyBytes,
            signatureBytes = signature.Length,
            tokenChars = token.Length,
            fitsInBrowserCookie = CookieName.Length + 1 + token.Length <= BrowserCookieLimit,
            fitsInNginxHeader = "Authorization: Bearer ".Length + token.Length <= ProxyHeaderLimit,
            signMicroseconds = Bench.Microseconds(() => signer.Sign(signingInput)),
            verifyMicroseconds = Bench.Microseconds(() => signer.Verify(signingInput, signature)),
        };
    }).ToList();

    return Results.Ok(new
    {
        machine = $"{Environment.OSVersion} / {Environment.ProcessorCount} cores / .NET {Environment.Version}",
        browserCookieLimitBytes = BrowserCookieLimit,
        nginxHeaderLimitBytes = ProxyHeaderLimit,
        results,
    });
});

// Issue a single token (copy it and test with curl, see README).
app.MapGet("/token/{alg}", (string alg, SignerRegistry registry) =>
{
    if (!registry.TryGet(alg, out var signer))
        return Results.NotFound(new { error = $"Unknown alg '{alg}'.", available = registry.Names });

    string token = Jwt.Create(signer, DemoClaims.Create());
    return Results.Ok(new { alg = signer.Alg, tokenChars = token.Length, token });
});

// Experiment 2: put the token where many web apps keep it - an HttpOnly cookie.
app.MapGet("/cookie/{alg}", (string alg, SignerRegistry registry, HttpResponse response) =>
{
    if (!registry.TryGet(alg, out var signer))
        return Results.NotFound(new { error = $"Unknown alg '{alg}'.", available = registry.Names });

    string token = Jwt.Create(signer, DemoClaims.Create());
    var options = new CookieOptions { HttpOnly = true, SameSite = SameSiteMode.Lax, Path = "/" };

    response.Cookies.Append(CookieName, token, options);
    response.Cookies.Append(IssuedAlgCookie, signer.Alg, options);

    int cookieBytes = CookieName.Length + 1 + token.Length;
    return Results.Ok(new
    {
        alg = signer.Alg,
        cookieBytes,
        browserLimitBytes = BrowserCookieLimit,
        expectation = cookieBytes <= BrowserCookieLimit
            ? "Within the limit. Now open /whoami - you should be authenticated."
            : "Over the limit. The server sent it, but the browser will silently drop it. Now open /whoami.",
    });
});

// Validate whatever token the client actually sent.
app.MapGet("/whoami", (HttpRequest request, SignerRegistry registry) =>
{
    string? authorization = request.Headers.Authorization;
    bool fromHeader = authorization?.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) == true;

    string? token = fromHeader ? authorization!["Bearer ".Length..].Trim() : request.Cookies[CookieName];
    string source = fromHeader ? "Authorization header" : "cookie";
    string? expectedAlg = fromHeader ? null : request.Cookies[IssuedAlgCookie];

    if (token is null)
    {
        return Results.Ok(new
        {
            authenticated = false,
            source,
            note = expectedAlg is null
                ? "No token received. Call /cookie/{alg} first, or send 'Authorization: Bearer <token>'."
                : $"You requested a {expectedAlg} cookie, but the browser sent nothing: it rejected the oversized cookie.",
        });
    }

    var result = Jwt.Validate(token, registry);

    // If the browser rejected a new big cookie, it keeps sending the OLD one - easy to miss in real apps.
    bool staleCookie = expectedAlg is not null &&
                       !string.Equals(expectedAlg, result.Alg, StringComparison.OrdinalIgnoreCase);

    return Results.Ok(new
    {
        authenticated = result.Valid,
        source,
        alg = result.Alg,
        tokenChars = token.Length,
        error = result.Error,
        note = staleCookie
            ? $"You requested a {expectedAlg} cookie, but the browser sent an older {result.Alg} one: the new cookie was rejected and the old one kept."
            : null,
        claims = result.Claims,
    });
});

app.Run();

/// <summary>Quick micro-benchmark. Good enough to compare orders of magnitude; use BenchmarkDotNet for an article.</summary>
static class Bench
{
    public static double Microseconds(Action action, int warmup = 20, int iterations = 200)
    {
        for (int i = 0; i < warmup; i++) action(); // let JIT and the crypto provider warm up

        long start = Stopwatch.GetTimestamp();
        for (int i = 0; i < iterations; i++) action();

        return Math.Round(Stopwatch.GetElapsedTime(start).TotalMicroseconds / iterations, 1);
    }
}
