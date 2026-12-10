using System.Reflection;
using Cdax.Identity.Passkeys;
using Cdax.Testing.ModuleContracts;

namespace Cdax.Identity.Tests;

/// <summary>The Module.Identity.Abstractions public API contract (doc 49 section 8).</summary>
public sealed class Module_Identity_Abstractions_ApiContract : ModuleApiSurfaceContractTests
{
    protected override Assembly ModuleAssembly => typeof(PasskeyCredential).Assembly;

    protected override ModuleApiVersion ApiVersion => new(1, 1, 0);

    protected override string SnapshotPath => ModuleContractPaths.ApiSnapshot("Module.Identity.Abstractions");
}
