namespace Cdax.Identity;

/// <summary>Unpadded base64url encoding, used for codes and challenges.</summary>
internal static class Base64Url
{
    internal static string Encode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
