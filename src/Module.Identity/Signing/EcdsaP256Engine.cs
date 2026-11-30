using System.Security.Cryptography;
using Cdax.Identity.Signing;

namespace Cdax.Identity.Signing;

/// <summary>ECDSA P-256 with SHA-256 from the .NET base library. Private key as PKCS#8, public key as SubjectPublicKeyInfo, signature as IEEE P1363.</summary>
public sealed class EcdsaP256Engine : ISigningAlgorithmEngine
{
    /// <inheritdoc />
    public SigningAlgorithm Algorithm => SigningAlgorithm.EcdsaP256Sha256;

    /// <inheritdoc />
    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (key.ExportSubjectPublicKeyInfo(), key.ExportPkcs8PrivateKey());
    }

    /// <inheritdoc />
    public byte[] Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> data)
    {
        using var key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(privateKey, out _);
        return key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    /// <inheritdoc />
    public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(publicKey, out _);
            return key.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
