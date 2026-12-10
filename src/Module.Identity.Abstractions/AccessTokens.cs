namespace Cdax.Identity.Http;

/// <summary>
/// The device and person behind a verified access token. The token is a bearer credential scoped to one device and its person. This
/// library carries the value only; attaching it to a request is the host's concern.
/// <para>
/// <paramref name="DeviceRevision"/> is the revision the device had when the token was issued; 0 for a token that names none. A host
/// compares it with the device's current revision, so a token issued before a revoke or a resume is refused.
/// </para>
/// </summary>
public sealed record AuthenticatedCaller(Guid DeviceId, Guid HumanId, int DeviceRevision)
{
    /// <summary>A caller whose token names no device revision (revision 0).</summary>
    public AuthenticatedCaller(Guid deviceId, Guid humanId) : this(deviceId, humanId, 0)
    {
    }
}

/// <summary>
/// Checks a bearer access token's signature and expiry and reads its device and person. Expiry is judged by the verifier's own clock.
/// Does not check revocation; the caller of the verifier must look the device up for that.
/// </summary>
public interface IAccessTokenVerifier
{
    /// <summary>True when the token is valid; <paramref name="caller"/> is set only then and is null otherwise.</summary>
    bool TryVerify(string bearerToken, out AuthenticatedCaller caller);
}
