using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

/// <summary>
/// A JWS signing algorithm: signs and verifies the "header.payload" bytes of a JWT.
/// </summary>
public interface IJwtSigner : IDisposable
{
    /// <summary>Value of the JWT "alg" header.</summary>
    string Alg { get; }

    /// <summary>Size of the exported public key (what a JWKS endpoint would publish).</summary>
    int PublicKeyBytes { get; }

    byte[] Sign(byte[] data);
    bool Verify(byte[] data, byte[] signature);
}

/// <summary>Classic RSA PKCS#1 v1.5 + SHA-256: the most common JWT algorithm today.</summary>
public sealed class Rs256Signer : IJwtSigner
{
    private readonly RSA _key = RSA.Create(2048);

    public string Alg => "RS256";
    public int PublicKeyBytes => _key.ExportSubjectPublicKeyInfo().Length;

    public byte[] Sign(byte[] data) =>
        _key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    public bool Verify(byte[] data, byte[] signature) =>
        _key.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    public void Dispose() => _key.Dispose();
}

/// <summary>ECDSA P-256 + SHA-256: the compact classic option (64-byte signatures).</summary>
public sealed class Es256Signer : IJwtSigner
{
    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public string Alg => "ES256";
    public int PublicKeyBytes => _key.ExportSubjectPublicKeyInfo().Length;

    // Default .NET format is IEEE P1363 (r || s), which is exactly what JWS expects.
    public byte[] Sign(byte[] data) => _key.SignData(data, HashAlgorithmName.SHA256);

    public bool Verify(byte[] data, byte[] signature) =>
        _key.VerifyData(data, signature, HashAlgorithmName.SHA256);

    public void Dispose() => _key.Dispose();
}

/// <summary>
/// Post-quantum ML-DSA (FIPS 204). "alg" names follow the IETF JOSE draft
/// (draft-ietf-cose-dilithium): ML-DSA-44, ML-DSA-65, ML-DSA-87.
/// </summary>
public sealed class MlDsaSigner : IJwtSigner
{
    private readonly MLDsa _key;

    public MlDsaSigner(MLDsaAlgorithm algorithm, string alg)
    {
        _key = MLDsa.GenerateKey(algorithm);
        Alg = alg;
    }

    public string Alg { get; }
    public int PublicKeyBytes => _key.ExportMLDsaPublicKey().Length;

    public byte[] Sign(byte[] data) => _key.SignData(data);

    // Demo shortcut: we verify with the same key object. In production the API
    // would only hold the public key, fetched from the issuer's JWKS endpoint.
    public bool Verify(byte[] data, byte[] signature) => _key.VerifyData(data, signature);

    public void Dispose() => _key.Dispose();
}

/// <summary>All algorithms this demo can issue and accept, keyed by "alg".</summary>
public sealed class SignerRegistry : IDisposable
{
    private readonly Dictionary<string, IJwtSigner> _signers = new(StringComparer.OrdinalIgnoreCase);

    public SignerRegistry()
    {
        Add(new Rs256Signer());
        Add(new Es256Signer());

        // ML-DSA needs OS support: Windows 11 / Server 2025 with PQC updates, or OpenSSL 3.5+.
        if (MLDsa.IsSupported)
        {
            Add(new MlDsaSigner(MLDsaAlgorithm.MLDsa44, "ML-DSA-44"));
            Add(new MlDsaSigner(MLDsaAlgorithm.MLDsa65, "ML-DSA-65"));
            Add(new MlDsaSigner(MLDsaAlgorithm.MLDsa87, "ML-DSA-87"));
        }
    }

    public IEnumerable<IJwtSigner> All => _signers.Values;
    public IEnumerable<string> Names => _signers.Keys;

    public bool TryGet(string alg, [NotNullWhen(true)] out IJwtSigner? signer) =>
        _signers.TryGetValue(alg, out signer);

    private void Add(IJwtSigner signer) => _signers[signer.Alg] = signer;

    public void Dispose()
    {
        foreach (var signer in _signers.Values) signer.Dispose();
    }
}
