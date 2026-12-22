using K9.Api.Assessments;

namespace K9.Api.Data;

/// <summary>
/// One uploaded Prowler file. Append-only: an import is written once, when it commits.
/// </summary>
public sealed class AssessmentImport
{
    public Guid Id { get; init; }
    public Guid OrganizationId { get; init; }
    /// <summary>Lower-case hex SHA-256 of the uploaded bytes; unique per organization.</summary>
    public required string FileSha256 { get; init; }
    public long FileBytes { get; init; }
    public Guid? ImportedBy { get; init; }
    public DateTimeOffset ImportedAt { get; init; }

    public int ObservationsReceived { get; init; }
    public int ObservationsRecorded { get; init; }
    public int ObservationsAlreadyKnown { get; init; }
    public int ObservationsCollapsed { get; init; }
    public int FindingsOpened { get; init; }
    public int FindingsReopened { get; init; }
    public int FindingsFixed { get; init; }
}

/// <summary>
/// One finding of one scan. Append-only: history is never updated or deleted, by the
/// runtime role or the owner (triggers). Findings are recomputed from these rows.
/// </summary>
public sealed class FindingObservation
{
    public long Id { get; init; }
    public Guid OrganizationId { get; init; }
    public Guid ImportId { get; init; }
    public required byte[] IdentityHash { get; init; }

    public required string Provider { get; init; }
    public required string AccountUid { get; init; }
    public required string CheckId { get; init; }
    public required string Location { get; init; }
    public required string ResourceUid { get; init; }
    public required string ResourceName { get; init; }

    public DateTimeOffset ScanTime { get; init; }

    /// <summary>The Prowler <c>status_code</c>: PASS, FAIL, MANUAL or MUTED.</summary>
    public required string Result { get; init; }
    public bool Muted { get; init; }
    public int SeverityId { get; init; }
    public required string StatusDetail { get; init; }
    public required string ResourceType { get; init; }

    public required string Title { get; init; }
    public required string Severity { get; init; }
    public string? Remediation { get; init; }

    public required string ProwlerFindingUid { get; init; }
    public string? ProwlerScanId { get; init; }
    public required string ProwlerVersion { get; init; }
    public required string OcsfVersion { get; init; }

    /// <summary>The exact allowlisted content the fingerprint was computed over.</summary>
    public required string CanonicalContent { get; init; }
    public int FingerprintVersion { get; init; }
    public required byte[] Fingerprint { get; init; }

    public DateTimeOffset CreatedAt { get; init; }
}

/// <summary>
/// The current state of an identity, derived from its whole observation history. The
/// importer maintains it inside the same transaction that records the observations.
/// </summary>
public sealed class Finding
{
    public Guid Id { get; init; }
    public Guid OrganizationId { get; init; }
    public required byte[] IdentityHash { get; init; }

    public required string Provider { get; init; }
    public required string AccountUid { get; init; }
    public required string CheckId { get; init; }
    public required string Location { get; init; }
    public required string ResourceUid { get; init; }
    public required string ResourceName { get; init; }

    public required string Title { get; set; }
    public required string Severity { get; set; }
    public FindingStatus Status { get; set; }
    /// <summary><c>scanner_reported</c> when fixed by a Prowler PASS, else null.</summary>
    public string? Verification { get; set; }
    public bool Reopened { get; set; }
    public bool NeedsReview { get; set; }
    public bool MutedInSource { get; set; }
    public bool Reassessed { get; set; }

    public DateTimeOffset OpenSince { get; set; }
    public DateTimeOffset? FixedAt { get; set; }
    public long DecisiveObservationId { get; set; }
    public long LatestObservationId { get; set; }
    public DateTimeOffset DecidedAt { get; set; }
    public DateTimeOffset LastObservedAt { get; set; }

    public DateTimeOffset CreatedAt { get; init; }
    public DateTimeOffset UpdatedAt { get; set; }
}
