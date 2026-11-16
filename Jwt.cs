using System.Buffers.Text;
using System.Text;
using System.Text.Json;

public sealed record ValidationResult(bool Valid, string? Alg, JsonElement? Claims, string? Error);

/// <summary>
/// Minimal hand-rolled JWT (JWS compact serialization): base64url(header).base64url(payload).base64url(signature).
/// Microsoft.IdentityModel does not support ML-DSA yet, so we build the token by hand.
/// Fine for experiments; in production use a vetted library once it supports PQC.
/// </summary>
public static class Jwt
{
    public static string Create(IJwtSigner signer, object payload)
    {
        var header = new Dictionary<string, string> { ["alg"] = signer.Alg, ["typ"] = "JWT" };

        string encodedHeader = Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(header));
        string encodedPayload = Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(payload));
        string signingInput = $"{encodedHeader}.{encodedPayload}";

        byte[] signature = signer.Sign(Encoding.ASCII.GetBytes(signingInput));
        return $"{signingInput}.{Base64Url.EncodeToString(signature)}";
    }

    public static ValidationResult Validate(string token, SignerRegistry registry)
    {
        string[] parts = token.Split('.');
        if (parts.Length != 3)
            return new(false, null, null, "A JWT must have exactly 3 parts.");

        try
        {
            string? alg;
            using (var header = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[0])))
            {
                alg = header.RootElement.TryGetProperty("alg", out var a) ? a.GetString() : null;
            }

            // Security: never let the token pick an arbitrary algorithm ("alg confusion").
            // We only accept algorithms we hold keys for. Real systems also pin alg per key ("kid").
            if (alg is null || !registry.TryGet(alg, out var signer))
                return new(false, alg, null, $"Unsupported alg '{alg}'.");

            byte[] signingInput = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
            byte[] signature = Base64Url.DecodeFromChars(parts[2]);

            if (!signer.Verify(signingInput, signature))
                return new(false, alg, null, "Invalid signature.");

            JsonElement claims;
            using (var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1])))
            {
                claims = payload.RootElement.Clone();
            }

            if (claims.TryGetProperty("exp", out var exp) &&
                DateTimeOffset.UtcNow.ToUnixTimeSeconds() > exp.GetInt64())
                return new(false, alg, claims, "Token expired.");

            return new(true, alg, claims, null);
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            return new(false, null, null, "Malformed token.");
        }
    }
}

/// <summary>A realistic access-token payload, so token sizes are close to production.</summary>
public static class DemoClaims
{
    public static Dictionary<string, object> Create()
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        return new()
        {
            ["iss"] = "https://auth.example.com",
            ["aud"] = "api.example.com",
            ["sub"] = "user-42",
            ["name"] = "Demo User",
            ["email"] = "demo@example.com",
            ["roles"] = new[] { "user", "admin" },
            ["iat"] = now,
            ["exp"] = now + 15 * 60, // 15 minutes
        };
    }
}
