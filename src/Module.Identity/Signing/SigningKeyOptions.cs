namespace Cdax.Identity.Signing;

/// <summary>Settings of the signing key service (doc 14, <c>identity.signing.*</c>).</summary>
public sealed class SigningKeyOptions
{
    /// <summary>Rotation needs approval. Default true; the floor is on, so a host may only turn it off with an explicit, audited change.</summary>
    public bool RotateRequiresApproval { get; init; } = true;

    /// <summary>Reading a public key or the key list needs approval. Default false: a public key is not secret.</summary>
    public bool ExportRequiresApproval { get; init; }
}
