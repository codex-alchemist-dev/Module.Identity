# Module.Identity

Shared identity contracts for CDAX modules: sign-in handoff codes, passkey (WebAuthn) ports, passkey credential contracts and access-token callers. Contracts and pure in-memory logic only. Providers (WebAuthn/CBOR, Postgres stores, ASP.NET endpoints, OS and cloud key stores) stay in each program.

- Namespace: `Cdax.Identity` (`Cdax.Identity.Passkeys`, `Cdax.Identity.Http`). Packages: `Module.Identity.Abstractions`, `Module.Identity`.
- Depends on: `Cdax.Core` (`PrincipalKind`), as a submodule and project reference. Nothing else. In a program that mounts this repo, that program's `external/Cdax.Core` is used (one copy).
- Licence: AGPL-3.0-only (module exception under the public module API).

## Usage

Handoff codes (sign-in redeem, 60 s, single use, audience-bound):

```csharp
using Cdax.Core;
using Cdax.Identity;

IHandoffCodeStore codes = new InMemoryHandoffCodeStore(); // defaults: admin, native
var who = new SignInIdentity(personId, PrincipalKind.User, deviceId);

string code = await codes.IssueAsync(who, SignInAudiences.Native, DateTimeOffset.UtcNow);
SignInIdentity? redeemed = await codes.RedeemAsync(code, SignInAudiences.Native, DateTimeOffset.UtcNow);
// A second redeem, a late redeem or a wrong audience returns null, and the code is burnt.
```

Passkey challenges (60 s, single use):

```csharp
IPasskeyChallengeStore challenges = new InMemoryPasskeyChallengeStore();
PasskeyChallenge issued = await challenges.IssueAsync(DateTimeOffset.UtcNow);
// Send issued.Id and issued.Challenge to the page. When the assertion arrives:
string? challenge = await challenges.ConsumeAsync(assertionChallengeId, DateTimeOffset.UtcNow);
```

Second-factor policy (pure rules, no state):

```csharp
TwoFactorPolicy effective = TwoFactorRules.Effective(configured, multiHuman: true, publiclyReachable: true);
bool ok = TwoFactorRules.TryValidate(configured, multiHuman: true, publiclyReachable: true, out string? error);
bool satisfied = TwoFactorRules.IsSatisfied(effective, elevated, factorsSeen); // two distinct SignInFactorClass values
```

Signing keys (doc 14, PROPOSED): named keys generated inside the service, sealed at rest, with no method that returns a private key.

```csharp
using Cdax.Identity.Signing;

var svc = new SigningKeyService([new EcdsaP256Engine()], new AesGcmKeySealer(kek32), store, auditSink, approvalGate);
await svc.CreateAsync("export", SigningAlgorithm.EcdsaP256Sha256, actor: "setup", ct);
SigningResult sig = await svc.SignAsync("export", bytes, actor: "export-module", ct);   // 64-byte P1363 signature
bool ok = await svc.VerifyAsync("export", bytes, sig.Signature, version: null, ct);       // any version, so old exports verify
await svc.RotateAsync("export", actor: "owner", ct);                                      // needs the approval gate; old private key destroyed
```

`Ed25519` is a contract value only: the .NET base library has no Ed25519, so a host or package must register an `ISigningAlgorithmEngine` for it. Until then the service refuses it with `UnsupportedAlgorithm`. Hosts supply `ISigningKeyStore` (Postgres), `IKeySealer` (over the install KEK), `ISigningAuditSink` and `ISigningApprovalGate`.

Custom audiences: `InMemoryHandoffCodeStore.WithAudiences(["console"], capacity)` replaces the defaults.

## Projects

| Project | Contents |
|---|---|
| `Module.Identity.Abstractions` | `SignInFactorClass`, `TwoFactorPolicy`, `SignInAudiences`, `SignInIdentity`, `IHandoffCodeStore`, `IPasskeyChallengeStore`, `IPasskeyAssertionVerifier`, `IPasskeyEnrolment`, `PasskeyCredential`, `IPasskeyCredentialStore`, `IEnrolmentCaller`, `AuthenticatedCaller`, `IAccessTokenVerifier` |
| `Module.Identity` | `InMemoryHandoffCodeStore`, `InMemoryPasskeyChallengeStore` (bounded, single-use, 60 s, no host assumptions) and `TwoFactorRules` (floor, validation, satisfaction) |

## Behaviour notes

- Handoff codes are 60 s, single use, hashed at rest, and bound to an audience. A wrong-audience or late redeem burns the code.
- The default audiences are `admin` and `native`. Hosts may pass their own set to `InMemoryHandoffCodeStore`.
- `SignInIdentity` takes `Cdax.Core.PrincipalKind`. Passkeys sign in people, so the normal kind is `User`.

## Stays in the consuming program

- Handoff redeemer that adapts to an admin web panel, and any deny-all verifier that depends on it.
- Sign-in HTTP endpoints, passkey enrolment and WebAuthn verification (CBOR, attestation, signatures).
- Durable (Postgres) stores and the ASP.NET authentication middleware and `HttpContext` extensions.
- Roles and groups (depend on approvals and biometric contracts; a later wave), leases, GitHub App and TOTP providers.

## Build

CI (`.github/workflows/ci.yml`) checks out submodules recursively, then builds, tests and format-verifies in Release.

Targets: .NET 11 (current stable) and the .NET 12 preview (advisory; follows `Cdax.Core` once it adds the preview target).

Clone with submodules: `git clone --recurse-submodules`. Needs the .NET 11 SDK (version in `global.json`). `Cdax.Core` comes from the `external/Cdax.Core` submodule. In a program that mounts this repo as a submodule, that program's own Cdax.Core project is used instead, so there is one copy.

    dotnet restore Module.Identity.slnx
    dotnet build Module.Identity.slnx -c Release
    dotnet test tests/Module.Identity.Tests -c Release
    dotnet format Module.Identity.slnx --verify-no-changes

Test method names keep underscores (CA1707 suppressed in the test project).
