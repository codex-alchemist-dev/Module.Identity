namespace Cdax.Identity;

/// <summary>
/// The kinds of proof a sign-in can present. Two distinct classes make a second factor. A passkey with user verification plus a
/// device biometric assertion counts as two classes, so one conforming device can satisfy the floor.
/// </summary>
public enum SignInFactorClass
{
    /// <summary>A WebAuthn passkey with user verification.</summary>
    Passkey = 0,

    /// <summary>A biometric assertion from the device the person signs in on.</summary>
    DeviceBiometric = 1,

    /// <summary>A hardware security key.</summary>
    HardwareKey = 2,

    /// <summary>A device-bound refresh credential.</summary>
    RefreshCredential = 3,
}

/// <summary>
/// How many distinct factor classes a sign-in must present. The values are ordered from least to most strict, so a configured value
/// below the install's floor can be detected with a plain comparison.
/// </summary>
public enum TwoFactorPolicy
{
    /// <summary>No second factor is required.</summary>
    Optional = 0,

    /// <summary>Principals that hold elevated capabilities must present two distinct factor classes.</summary>
    RequiredForElevated = 1,

    /// <summary>Every principal must present two distinct factor classes.</summary>
    RequiredForAll = 2,
}
