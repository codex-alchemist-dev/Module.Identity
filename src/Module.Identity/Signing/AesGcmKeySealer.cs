using System.Security.Cryptography;
using Cdax.Identity.Signing;

namespace Cdax.Identity.Signing;

/// <summary>Reference sealer: AES-256-GCM under a 32-byte key-encryption key. Layout: 12-byte nonce, 16-byte tag, ciphertext.</summary>
public sealed class AesGcmKeySealer : IKeySealer
{
    private const int _nonceSize = 12;
    private const int _tagSize = 16;
    private readonly byte[] _kek;

    /// <summary>Creates a sealer; the key is copied.</summary>
    public AesGcmKeySealer(ReadOnlySpan<byte> kek)
    {
        if (kek.Length != 32)
        {
            throw new ArgumentException("The key-encryption key must be 32 bytes.", nameof(kek));
        }

        _kek = kek.ToArray();
    }

    /// <inheritdoc />
    public byte[] Seal(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        var output = new byte[_nonceSize + _tagSize + plaintext.Length];
        var nonce = output.AsSpan(0, _nonceSize);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(_kek, _tagSize);
        aes.Encrypt(nonce, plaintext, output.AsSpan(_nonceSize + _tagSize), output.AsSpan(_nonceSize, _tagSize), associatedData);
        return output;
    }

    /// <inheritdoc />
    public byte[] Unseal(ReadOnlySpan<byte> sealedValue, ReadOnlySpan<byte> associatedData)
    {
        if (sealedValue.Length < _nonceSize + _tagSize)
        {
            throw new CryptographicException("Sealed value is too short.");
        }

        var plain = new byte[sealedValue.Length - _nonceSize - _tagSize];
        using var aes = new AesGcm(_kek, _tagSize);
        aes.Decrypt(sealedValue[.._nonceSize], sealedValue[(_nonceSize + _tagSize)..], sealedValue.Slice(_nonceSize, _tagSize), plain, associatedData);
        return plain;
    }
}
