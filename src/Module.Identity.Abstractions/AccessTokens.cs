namespace Cdax.Identity.Http;

/// <summary>
/// The device and person behind a verified access token. The token is a bearer credential scoped to one device and its person. This
/// library carries the value only; attaching it to a request is the host's concern.
/// </summary>
public sealed record AuthenticatedCaller(Guid DeviceId, Guid HumanId);

/// <summary>
/// Checks a bearer access token's signature and expiry and reads its device and person. Expiry is judged by the verifier's own clock.
/// Does not check revocation; the caller of the verifier must look the device up for that.
/// </summary>
public interface IAccessTokenVerifier
{
    /// <summary>True when the token is valid; <paramref name="caller"/> is set only then and is null otherwise.</summary>
    bool TryVerify(string bearerToken, out AuthenticatedCaller caller);
}
