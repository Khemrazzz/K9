using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace K9.Api.Assessments;

/// <summary>
/// What K9 considers "the same check on the same resource". Prowler's finding UID and scan
/// ID are traceability metadata only. See docs/prowler-import-contract.md for why every
/// component is needed.
/// </summary>
public sealed record CanonicalIdentity(
    Guid OrganizationId,
    string Provider,
    string AccountUid,
    string CheckId,
    string Location,
    string ResourceUid,
    string ResourceName)
{
    public static CanonicalIdentity For(Guid organizationId, ParsedObservation observation) =>
        new(organizationId, observation.Provider, observation.AccountUid, observation.CheckId,
            observation.Location, observation.ResourceUid, observation.ResourceName);

    /// <summary>
    /// An unambiguous encoding of every component (a JSON array). JSON escaping makes it
    /// impossible for two different component lists to produce the same key.
    /// </summary>
    public string CanonicalKey => JsonSerializer.Serialize(new[]
    {
        OrganizationId.ToString("D"),
        Provider,
        AccountUid,
        CheckId,
        Location,
        ResourceUid,
        ResourceName,
    });

    /// <summary>SHA-256 of <see cref="CanonicalKey"/>.</summary>
    public byte[] Hash => SHA256.HashData(Encoding.UTF8.GetBytes(CanonicalKey));
}
