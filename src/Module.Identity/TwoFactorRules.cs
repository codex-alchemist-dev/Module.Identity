namespace Cdax.Identity;

/// <summary>
/// Pure rules for the second-factor policy: the floor a public multi-human install cannot configure below, validation of a configured
/// value against that floor, and whether a sign-in satisfies the policy. No state, no I/O.
/// </summary>
public static class TwoFactorRules
{
    /// <summary>The number of distinct factor classes a satisfied sign-in presents.</summary>
    public const int RequiredDistinctClasses = 2;

    /// <summary>
    /// The lowest policy an install may run. A multi-human install that is publicly reachable is floored at
    /// <see cref="TwoFactorPolicy.RequiredForElevated"/>. Any other install is floored at <see cref="TwoFactorPolicy.Optional"/>.
    /// </summary>
    public static TwoFactorPolicy Floor(bool multiHuman, bool publiclyReachable) =>
        multiHuman && publiclyReachable ? TwoFactorPolicy.RequiredForElevated : TwoFactorPolicy.Optional;

    /// <summary>
    /// Checks a configured policy against the floor. A value below the floor is rejected with a message; a value at or above it is
    /// accepted. The floor lifts only when the install stops being publicly reachable, never through configuration alone.
    /// </summary>
    /// <param name="configured">The policy the operator set.</param>
    /// <param name="multiHuman">True when the install has more than one human member.</param>
    /// <param name="publiclyReachable">True when the install accepts connections from outside its network.</param>
    /// <param name="error">Null when accepted; otherwise a message that names the floor.</param>
    /// <returns>True when the configured value is at or above the floor.</returns>
    public static bool TryValidate(TwoFactorPolicy configured, bool multiHuman, bool publiclyReachable, out string? error)
    {
        var floor = Floor(multiHuman, publiclyReachable);
        if (configured < floor)
        {
            error = $"Two-factor policy '{configured}' is below the floor '{floor}' for this install (multi-human: {multiHuman}, publicly reachable: {publiclyReachable}).";
            return false;
        }

        error = null;
        return true;
    }

    /// <summary>
    /// The effective policy: the configured value, raised to the floor when the value is below it. Use <see cref="TryValidate"/> to
    /// refuse a below-floor value instead of raising it.
    /// </summary>
    public static TwoFactorPolicy Effective(TwoFactorPolicy configured, bool multiHuman, bool publiclyReachable)
    {
        var floor = Floor(multiHuman, publiclyReachable);
        return configured < floor ? floor : configured;
    }

    /// <summary>
    /// True when a sign-in with these factor classes satisfies the policy. <paramref name="elevated"/> is computed by the caller from
    /// roles and capabilities; this rule does not look at role names.
    /// </summary>
    /// <param name="policy">The effective policy.</param>
    /// <param name="elevated">True when the principal holds an elevated capability.</param>
    /// <param name="factorsSeen">The factor classes the sign-in presented. Repeats count once.</param>
    public static bool IsSatisfied(TwoFactorPolicy policy, bool elevated, IEnumerable<SignInFactorClass> factorsSeen)
    {
        ArgumentNullException.ThrowIfNull(factorsSeen);

        var required = policy switch
        {
            TwoFactorPolicy.Optional => false,
            TwoFactorPolicy.RequiredForElevated => elevated,
            TwoFactorPolicy.RequiredForAll => true,
            _ => throw new ArgumentOutOfRangeException(nameof(policy), policy, "Unknown two-factor policy."),
        };

        if (!required)
        {
            return true;
        }

        return factorsSeen.Distinct().Count() >= RequiredDistinctClasses;
    }
}
