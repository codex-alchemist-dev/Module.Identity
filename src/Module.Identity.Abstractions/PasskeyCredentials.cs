namespace Cdax.Identity.Passkeys;

/// <summary>A registered passkey of an active person.</summary>
/// <param name="Id">The row id.</param>
/// <param name="HumanId">The person the passkey signs in.</param>
/// <param name="CredentialId">The authenticator's credential id.</param>
/// <param name="PublicKey">The credential public key as SubjectPublicKeyInfo DER.</param>
/// <param name="SignCount">The last accepted signature counter.</param>
/// <param name="DeviceId">The device the passkey was enrolled from.</param>
/// <param name="Label">The name the person gave the passkey.</param>
/// <param name="CreatedAt">When the passkey was registered.</param>
/// <param name="RevokedAt">When the passkey was revoked, or null while it is active.</param>
public sealed record PasskeyCredential(
    Guid Id,
    Guid HumanId,
    byte[] CredentialId,
    byte[] PublicKey,
    long SignCount,
    Guid DeviceId,
    string Label,
    DateTimeOffset CreatedAt,
    DateTimeOffset? RevokedAt = null);

/// <summary>Where passkeys are kept. The one credential port for passkey sign-in.</summary>
public interface IPasskeyCredentialStore
{
    /// <summary>The active credential with this id, or null when it is unknown or revoked.</summary>
    Task<PasskeyCredential?> FindAsync(byte[] credentialId, CancellationToken cancellationToken = default);

    /// <summary>The credential ids this person has registered and not revoked.</summary>
    Task<IReadOnlyList<byte[]>> CredentialIdsAsync(Guid humanId, CancellationToken cancellationToken = default);

    /// <summary>The number of active (not revoked) credentials this person has.</summary>
    Task<int> CountAsync(Guid humanId, CancellationToken cancellationToken = default);

    /// <summary>Stores a new credential. False when that credential id is already registered, revoked ones included.</summary>
    Task<bool> AddAsync(PasskeyCredential credential, CancellationToken cancellationToken = default);

    /// <summary>
    /// Records the new signature counter if the stored one is still <paramref name="expected"/> (compare and set), so two
    /// concurrent assertions cannot both succeed on a cloned credential. False when the stored value had moved, or when the
    /// credential is unknown or revoked. <paramref name="usedAt"/> is when the assertion happened; a store that keeps a
    /// last-used time records it.
    /// </summary>
    Task<bool> TryAdvanceSignCountAsync(
        Guid id,
        long expected,
        long updated,
        DateTimeOffset usedAt,
        CancellationToken cancellationToken = default);

    /// <summary>Revokes the credential at <paramref name="now"/>. False when it is unknown or already revoked.</summary>
    Task<bool> RevokeAsync(Guid id, DateTimeOffset now, CancellationToken cancellationToken = default);
}

/// <summary>The person an access token belongs to, when that person and device are active. The host binds it to its token verifier.</summary>
public interface IEnrolmentCaller
{
    /// <summary>The person's id and display name, or null when the token is not valid or its person or device is not active.</summary>
    Task<EnrolmentPerson?> ResolveAsync(string bearerToken, CancellationToken cancellationToken = default);
}

/// <summary>The signed-in person who is enrolling a passkey.</summary>
public sealed record EnrolmentPerson(Guid HumanId, string DisplayName);
