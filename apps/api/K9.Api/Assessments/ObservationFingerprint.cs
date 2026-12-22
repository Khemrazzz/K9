using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace K9.Api.Assessments;

/// <summary>
/// Decides whether two observations of the same identity and scan time say the same thing.
/// Computed over an explicit, versioned allowlist of fields, so fields that change on every
/// export (scan ID, resource dumps, field order) never cause false conflicts.
/// </summary>
public static class ObservationFingerprint
{
    public const int CurrentVersion = 1;

    /// <summary>The fields version 1 covers, in canonical (sorted) order.</summary>
    public static readonly IReadOnlyList<string> Version1Fields = ["muted", "resource_type", "result", "severity_id", "status_detail"];

    /// <summary>Canonical JSON (sorted keys, no whitespace) of exactly the version's fields.</summary>
    public static string CanonicalContent(ParsedObservation observation, int version = CurrentVersion)
    {
        if (version != CurrentVersion)
        {
            throw new ArgumentOutOfRangeException(nameof(version), version, $"Only fingerprint version {CurrentVersion} is known.");
        }

        // JsonObject writes properties in insertion order. Inserting the version's fields in
        // their sorted order therefore fixes the bytes for this version forever.
        var content = new JsonObject
        {
            ["muted"] = observation.Muted,
            ["resource_type"] = observation.ResourceType,
            ["result"] = ResultCode(observation.Result),
            ["severity_id"] = observation.SeverityId,
            ["status_detail"] = observation.StatusDetail,
        };
        return content.ToJsonString();
    }

    /// <summary>SHA-256 over the version tag and the canonical content. Unknown versions throw.</summary>
    public static byte[] Compute(string canonicalContent, int version = CurrentVersion)
    {
        if (version != CurrentVersion)
        {
            throw new ArgumentOutOfRangeException(nameof(version), version, $"Only fingerprint version {CurrentVersion} is known.");
        }

        return SHA256.HashData(Encoding.UTF8.GetBytes($"k9-observation-fingerprint:v{version}\n{canonicalContent}"));
    }

    /// <summary>The Prowler <c>status_code</c> spelling of a result, as stored in the fingerprint.</summary>
    internal static string ResultCode(CheckResult result) => result switch
    {
        CheckResult.Pass => "PASS",
        CheckResult.Fail => "FAIL",
        CheckResult.Manual => "MANUAL",
        CheckResult.Muted => "MUTED",
        _ => throw new ArgumentOutOfRangeException(nameof(result), result, "Unknown result."),
    };

    /// <summary>The inverse of <see cref="ResultCode"/> for stored observations.</summary>
    internal static CheckResult ParseResult(string code) => code switch
    {
        "PASS" => CheckResult.Pass,
        "FAIL" => CheckResult.Fail,
        "MANUAL" => CheckResult.Manual,
        "MUTED" => CheckResult.Muted,
        _ => throw new InvalidOperationException($"Stored observation has an unknown result '{code}'."),
    };
}
