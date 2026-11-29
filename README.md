# Module.Identity

Shared identity contracts for CDAX modules: sign-in handoff codes, passkey (WebAuthn) ports, passkey credential contracts and access-token callers. Contracts and pure in-memory logic only. Providers (WebAuthn/CBOR, Postgres stores, ASP.NET endpoints, OS and cloud key stores) stay in each program.

- Namespace: `Cdax.Identity` (`Cdax.Identity.Passkeys`, `Cdax.Identity.Http`). Packages: `Module.Identity.Abstractions`, `Module.Identity`.
- Depends on: `Cdax.Core` (`PrincipalKind`), as a submodule and project reference. Nothing else.
- Licence: AGPL-3.0-only (module exception under the public module API).

## Projects

| Project | Contents |
|---|---|
| `Module.Identity.Abstractions` | `SignInAudiences`, `SignInIdentity`, `IHandoffCodeStore`, `IPasskeyChallengeStore`, `IPasskeyAssertionVerifier`, `IPasskeyEnrolment`, `PasskeyCredential`, `IPasskeyCredentialStore`, `IEnrolmentCaller`, `AuthenticatedCaller`, `IAccessTokenVerifier` |
| `Module.Identity` | `InMemoryHandoffCodeStore` and `InMemoryPasskeyChallengeStore`: bounded, single-use, 60 s, no host assumptions |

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

Clone with submodules: `git clone --recurse-submodules`. Needs the .NET 11 SDK (version in `global.json`). `Cdax.Core` comes from the `external/Cdax.Core` submodule. In a program that mounts this repo as a submodule, that program's own Cdax.Core project is used instead, so there is one copy.

    dotnet restore Module.Identity.slnx
    dotnet build Module.Identity.slnx -c Release
    dotnet test tests/Module.Identity.Tests -c Release
    dotnet format Module.Identity.slnx --verify-no-changes

Test method names keep underscores (CA1707 suppressed in the test project).
