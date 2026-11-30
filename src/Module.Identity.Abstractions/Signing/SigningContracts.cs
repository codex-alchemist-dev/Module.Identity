namespace Cdax.Identity.Signing;

/// <summary>The signature algorithms a signing key can use.</summary>
public enum SigningAlgorithm
{
    /// <summary>ECDSA over NIST P-256 with SHA-256. Public key is SubjectPublicKeyInfo DER; signature is IEEE P1363 (<c>r || s</c>, 64 bytes).</summary>
    EcdsaP256Sha256 = 1,

    /// <summary>Ed25519 (RFC 8032). Public key is the raw 32 bytes; signature is 64 bytes. Needs an engine that the host supplies.</summary>
    Ed25519 = 2,
}

/// <summary>What a caller asks the signing service to do; used for approval, policy and audit.</summary>
public enum SigningOperation
{
    /// <summary>Create the first key of a purpose.</summary>
    Create = 1,
    /// <summary>Make a new version live and retire the old one.</summary>
    Rotate = 2,
    /// <summary>Sign bytes with the live key.</summary>
    Sign = 3,
    /// <summary>Verify a signature.</summary>
    Verify = 4,
    /// <summary>Read a public key or the key list.</summary>
    ExportPublic = 5,
}

/// <summary>Why the signing service refused.</summary>
public enum SigningFailure
{
    /// <summary>No key exists for the purpose (or version).</summary>
    NoSuchKey = 1,
    /// <summary>The purpose already has a key; use rotate.</summary>
    AlreadyExists = 2,
    /// <summary>No engine is registered for the algorithm. The service never substitutes another algorithm.</summary>
    UnsupportedAlgorithm = 3,
    /// <summary>The approval gate declined, or none is registered.</summary>
    ApprovalDenied = 4,
    /// <summary>The purpose text is not a valid purpose name.</summary>
    InvalidPurpose = 5,
    /// <summary>The sealed key could not be opened (wrong KEK, tampered record or moved record).</summary>
    UnsealFailed = 6,
    /// <summary>The audit sink failed, so the operation was not allowed to take effect.</summary>
    AuditFailed = 7,
    /// <summary>The version's private key was destroyed at rotation and cannot sign.</summary>
    KeyRetired = 8,
}

/// <summary>Thrown for every refusal; <see cref="Reason"/> is a fixed code and the message never carries key or message bytes.</summary>
public sealed class SigningKeyException : Exception
{
    /// <summary>Creates the exception.</summary>
    public SigningKeyException(SigningFailure reason) : base($"Signing key operation refused: {reason}.") => Reason = reason;

    /// <summary>The reason code.</summary>
    public SigningFailure Reason { get; }
}

/// <summary>One version of a signing key, public half only.</summary>
/// <param name="Purpose">The purpose name, for example <c>export</c>, <c>status</c> or <c>update</c>.</param>
/// <param name="Version">Starts at 1, rises by one at each rotation.</param>
/// <param name="Algorithm">The key's algorithm.</param>
/// <param name="PublicKey">The public key in the algorithm's encoding.</param>
/// <param name="Fingerprint">Lowercase hex SHA-256 of <paramref name="PublicKey"/>.</param>
/// <param name="CreatedAt">When this version was created.</param>
/// <param name="RetiredAt">When it was retired by a rotation, or null while live.</param>
public sealed record SigningKeyInfo(
    string Purpose,
    int Version,
    SigningAlgorithm Algorithm,
    byte[] PublicKey,
    string Fingerprint,
    DateTimeOffset CreatedAt,
    DateTimeOffset? RetiredAt)
{
    /// <summary>True while this is the version that signs.</summary>
    public bool IsLive => RetiredAt is null;
}

/// <summary>A detached signature and the key that made it.</summary>
/// <param name="Purpose">The key's purpose.</param>
/// <param name="Version">The key version that signed.</param>
/// <param name="Algorithm">The algorithm used.</param>
/// <param name="Signature">The signature bytes.</param>
public sealed record SigningResult(string Purpose, int Version, SigningAlgorithm Algorithm, byte[] Signature);

/// <summary>
/// The signing key kind. Keys are generated inside the service and sealed at rest; no member returns a private key.
/// Every operation is audited and may be gated by an approval.
/// </summary>
public interface ISigningKeyService
{
    /// <summary>Creates version 1 of a purpose. Throws <see cref="SigningKeyException"/> if one exists.</summary>
    Task<SigningKeyInfo> CreateAsync(string purpose, SigningAlgorithm algorithm, string actor, CancellationToken ct);

    /// <summary>Makes a new version live and destroys the old private key. Needs approval.</summary>
    Task<SigningKeyInfo> RotateAsync(string purpose, string actor, CancellationToken ct);

    /// <summary>Signs <paramref name="data"/> with the purpose's live key.</summary>
    Task<SigningResult> SignAsync(string purpose, ReadOnlyMemory<byte> data, string actor, CancellationToken ct);

    /// <summary>Verifies a signature against one version, or against every version when <paramref name="version"/> is null.</summary>
    Task<bool> VerifyAsync(string purpose, ReadOnlyMemory<byte> data, ReadOnlyMemory<byte> signature, int? version, CancellationToken ct);

    /// <summary>The live public key of a purpose.</summary>
    Task<SigningKeyInfo> GetPublicKeyAsync(string purpose, string actor, CancellationToken ct);

    /// <summary>Every version of a purpose, oldest first, so old signatures keep verifying.</summary>
    Task<IReadOnlyList<SigningKeyInfo>> ListAsync(string purpose, string actor, CancellationToken ct);
}

/// <summary>Approval for gated operations. With no gate registered the service refuses them.</summary>
public interface ISigningApprovalGate
{
    /// <summary>
    /// True when the operation on this purpose is approved. <paramref name="version"/> is the live key version the operation acts on, so an
    /// approval is bound to one key generation: a rotation approved for version 1 cannot also rotate version 2. A gate that answers
    /// "not yet" (the owner has not decided) returns false; the caller retries after the decision.
    /// </summary>
    Task<bool> ApproveAsync(SigningOperation operation, string purpose, int version, string actor, CancellationToken ct);
}

/// <summary>One audit record. Never carries key bytes or message bytes.</summary>
/// <param name="At">When.</param>
/// <param name="Operation">What was asked.</param>
/// <param name="Purpose">The key purpose.</param>
/// <param name="Version">The key version, or 0 when none applies.</param>
/// <param name="Algorithm">The algorithm, when known.</param>
/// <param name="Fingerprint">Public-key fingerprint, or empty.</param>
/// <param name="MessageDigest">SHA-256 hex of the signed message for a sign; empty otherwise.</param>
/// <param name="Actor">Who asked.</param>
/// <param name="Outcome">"ok" or the <see cref="SigningFailure"/> name.</param>
public sealed record SigningAuditRecord(
    DateTimeOffset At,
    SigningOperation Operation,
    string Purpose,
    int Version,
    SigningAlgorithm? Algorithm,
    string Fingerprint,
    string MessageDigest,
    string Actor,
    string Outcome);

/// <summary>Where audit records go. A host sink writes the install's audit log.</summary>
public interface ISigningAuditSink
{
    /// <summary>Writes a record. A throw makes create and rotate undo themselves and sign refuse.</summary>
    Task WriteAsync(SigningAuditRecord record, CancellationToken ct);
}

/// <summary>Wraps and unwraps private key bytes under the install's key-encryption key. Async because a host KEK may sit in a TPM, an OS store or a remote vault.</summary>
public interface IKeySealer
{
    /// <summary>Seals <paramref name="plaintext"/>, binding <paramref name="associatedData"/>. The result carries whatever the host needs to find the KEK again.</summary>
    ValueTask<byte[]> SealAsync(ReadOnlyMemory<byte> plaintext, ReadOnlyMemory<byte> associatedData, CancellationToken ct);

    /// <summary>Opens a sealed value; throws <see cref="System.Security.Cryptography.CryptographicException"/> on any mismatch.</summary>
    ValueTask<byte[]> UnsealAsync(ReadOnlyMemory<byte> sealedValue, ReadOnlyMemory<byte> associatedData, CancellationToken ct);
}

/// <summary>A stored key version. <see cref="SealedPrivateKey"/> is empty once the version is retired.</summary>
public sealed record SealedSigningKey(SigningKeyInfo Info, byte[] SealedPrivateKey);

/// <summary>Durable store for sealed keys. A host backs it with Postgres.</summary>
public interface ISigningKeyStore
{
    /// <summary>Adds a version. Returns false when that purpose and version already exist.</summary>
    Task<bool> TryAddAsync(SealedSigningKey key, CancellationToken ct);

    /// <summary>Every version of a purpose, oldest first.</summary>
    Task<IReadOnlyList<SealedSigningKey>> ListAsync(string purpose, CancellationToken ct);

    /// <summary>Marks a version retired and replaces its sealed private key with an empty value.</summary>
    Task RetireAsync(string purpose, int version, DateTimeOffset at, CancellationToken ct);

    /// <summary>Removes a version (undo of a failed create or rotate).</summary>
    Task RemoveAsync(string purpose, int version, CancellationToken ct);
}

/// <summary>Generates keys and signs for one algorithm.</summary>
public interface ISigningAlgorithmEngine
{
    /// <summary>The algorithm this engine implements.</summary>
    SigningAlgorithm Algorithm { get; }

    /// <summary>Makes a key pair. The private key is in the engine's own encoding and is sealed by the service at once.</summary>
    (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair();

    /// <summary>Signs with a private key.</summary>
    byte[] Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data);

    /// <summary>Verifies with a public key. Returns false for any malformed input.</summary>
    bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);
}
