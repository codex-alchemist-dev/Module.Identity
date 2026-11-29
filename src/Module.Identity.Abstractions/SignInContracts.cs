using Cdax.Core;

namespace Cdax.Identity;

/// <summary>
/// The audiences a handoff code can be issued for. A code redeems only for the audience it was issued for. Hosts may add their own
/// audiences by passing a set of known names to the stores; these two are the shared defaults.
/// </summary>
public static class SignInAudiences
{
    /// <summary>A browser-based admin panel that redeems a code over HTTP.</summary>
    public const string Admin = "admin";

    /// <summary>A native client that redeems a code at the host's handoff endpoint.</summary>
    public const string Native = "native";

    /// <summary>True when <paramref name="audience"/> is one of the shared defaults (<see cref="Admin"/> or <see cref="Native"/>). Ordinal, case sensitive.</summary>
    public static bool IsKnown(string? audience) =>
        string.Equals(audience, Admin, StringComparison.Ordinal) || string.Equals(audience, Native, StringComparison.Ordinal);
}

/// <summary>Names of the rate-limit buckets the sign-in routes belong to. Enforcement is the rate-limit module's job.</summary>
public static class SignInRateLimitBuckets
{
    /// <summary>The bucket for sign-in routes.</summary>
    public const string SignIn = "signin";
}

/// <summary>
/// A principal that proved possession of a passkey, and the device the passkey belongs to. Passkeys sign in people, so the kind is
/// normally <see cref="PrincipalKind.User"/>.
/// </summary>
public sealed record SignInIdentity(Guid PrincipalId, PrincipalKind Kind, Guid DeviceId);

/// <summary>A freshly issued WebAuthn challenge. <see cref="Id"/> is the handle the page sends back; <see cref="Challenge"/> is base64url.</summary>
public sealed record PasskeyChallenge(string Id, string Challenge, DateTimeOffset ExpiresAt);

/// <summary>
/// Stores the 60 s, single-use handoff codes. Only the SHA-256 hash of a code is kept. A code is bound to the audience it was issued
/// for: redeeming it for another audience fails and burns it.
/// </summary>
public interface IHandoffCodeStore
{
    /// <summary>Issues a code for <paramref name="audience"/>. The code is returned once and never stored.</summary>
    Task<string> IssueAsync(SignInIdentity identity, string audience, DateTimeOffset now, CancellationToken ct = default);

    /// <summary>Returns the identity and removes the code, or null when it is unknown, used, expired or issued for another audience.</summary>
    Task<SignInIdentity?> RedeemAsync(string code, string audience, DateTimeOffset now, CancellationToken ct = default);
}

/// <summary>Issues and consumes WebAuthn challenges. A challenge is single use and short lived.</summary>
public interface IPasskeyChallengeStore
{
    /// <summary>Issues a fresh challenge that expires 60 s after <paramref name="now"/>.</summary>
    Task<PasskeyChallenge> IssueAsync(DateTimeOffset now, CancellationToken ct = default);

    /// <summary>Returns the base64url challenge for <paramref name="id"/> and removes it, or null when unknown, used or expired.</summary>
    Task<string?> ConsumeAsync(string id, DateTimeOffset now, CancellationToken ct = default);
}

/// <summary>
/// Port for WebAuthn assertion verification. The sign-in module does no CBOR or signature work itself: an adapter over the passkey
/// library owns that. Null means the assertion was not valid for any known passkey, with no reason given.
/// </summary>
public interface IPasskeyAssertionVerifier
{
    /// <param name="challenge">The base64url challenge the assertion must answer.</param>
    /// <param name="assertionJson">The assertion as the page serialised it (the credential response fields, base64url encoded).</param>
    /// <param name="ct">Cancels the verification.</param>
    Task<SignInIdentity?> VerifyAsync(string challenge, string assertionJson, CancellationToken ct = default);
}

/// <summary>
/// Passkey enrolment for a person who is already signed in. The caller is named by the access token the route was called with; the
/// implementation decides who the token belongs to, so the route never trusts a person id from the body. Until an implementation is
/// registered, the host should answer "not implemented".
/// </summary>
public interface IPasskeyEnrolment
{
    /// <summary>The creation options (JSON for <c>navigator.credentials.create</c>) for the token's person, or null when the token is refused.</summary>
    Task<string?> BeginAsync(string bearerToken, CancellationToken ct = default);

    /// <summary>Verifies the attestation against the options last issued to that person and stores the passkey. False on any refusal.</summary>
    Task<bool> CompleteAsync(string bearerToken, string attestationJson, CancellationToken ct = default);
}
