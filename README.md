# PqcJwt

JWT signed with post-quantum **ML-DSA** (FIPS 204) vs classic **RS256** / **ES256**, on .NET 10.
The point: see what breaks in a real token format when signatures get much bigger.

## Requirements

- .NET 10 SDK
- For ML-DSA: Windows 11 / Windows Server 2025 with PQC updates, or Linux with OpenSSL 3.5+.
  Without it the app still runs, with RS256 and ES256 only (`/` shows `mlDsaSupported`).

## Run

```bash
dotnet run
```

## Experiments

### 1. Cost of each algorithm

Open http://localhost:5000/compare

For every algorithm: public key size, signature size, full token length,
whether it fits in a browser cookie (~4096 bytes) and in a single nginx header line (8 KB by default),
plus sign / verify time in microseconds.

### 2. Token in a cookie (use a browser, not curl - curl ignores cookie size limits)

1. http://localhost:5000/cookie/RS256 then http://localhost:5000/whoami - authenticated.
2. http://localhost:5000/cookie/ML-DSA-65 then http://localhost:5000/whoami - watch what happens.
   The browser silently drops the oversized cookie and keeps sending the **old** RS256 one.
   `/whoami` detects this and says so in `note`.
3. Try ML-DSA-44 and ML-DSA-87 too.

### 3. Token in the Authorization header

```bash
TOKEN=$(curl -s http://localhost:5000/token/ML-DSA-65 | jq -r .token)
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:5000/whoami | jq
```

PowerShell:

```powershell
$token = (Invoke-RestMethod http://localhost:5000/token/ML-DSA-65).token
Invoke-RestMethod http://localhost:5000/whoami -Headers @{ Authorization = "Bearer $token" }
```

## Notes

- The JWT is built by hand (`Jwt.cs`): Microsoft.IdentityModel does not support ML-DSA yet.
  Fine for experiments, not for production.
- `alg` names follow the IETF JOSE draft (draft-ietf-cose-dilithium): `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`.
- Keys are generated in memory at startup and lost on restart.
