using K9.Api.Audit;
using K9.Api.Data;
using K9.Api.Tenancy;
using Microsoft.EntityFrameworkCore;

namespace K9.Api.Assessments;

public sealed record ObservationScan(string Provider, string AccountUid, DateTimeOffset ScanTime);

public enum ImportExecutionStatus
{
    Created,
    Duplicate,
    Conflict,
}

/// <param name="Conflict">The incoming observation whose evidence disagrees with stored history.</param>
public sealed record ImportExecution(
    ImportExecutionStatus Status,
    AssessmentImport? Import = null,
    IReadOnlyList<ObservationScan>? Scans = null,
    ParsedObservation? Conflict = null);

/// <summary>
/// The import transaction from docs/prowler-import-contract.md: validate first, lock each
/// affected account, write append-only observations, recompute the affected findings from
/// their full history, audit, and commit. Any failure before the commit leaves nothing.
/// </summary>
public sealed class AssessmentImportService(K9DbContext db, RequestContext context, AuditLog audit)
{
    public async Task<ImportExecution> ExecuteAsync(
        Guid organizationId, byte[] file, string fileSha256, ReadResult read, CancellationToken ct)
    {
        var observations = read.Observations;
        var providers = observations.Select(o => o.Provider).Distinct(StringComparer.Ordinal).ToArray();
        var accounts = observations.Select(o => o.AccountUid).Distinct(StringComparer.Ordinal).ToArray();
        var pairs = observations.Select(o => (o.Provider, o.AccountUid)).Distinct().ToArray();
        var lockProviders = pairs.Select(p => p.Provider).ToArray();
        var lockAccounts = pairs.Select(p => p.AccountUid).ToArray();

        await using var transaction = await db.Database.BeginTransactionAsync(ct);

        // Serialize imports per account, in key order so two multi-account imports cannot
        // deadlock on each other. A key collision only makes them wait.
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            WITH keys AS (
                SELECT DISTINCT k9_assessment_lock_key({organizationId}, u.provider, u.account_uid) AS k
                FROM unnest({lockProviders}, {lockAccounts}) AS u(provider, account_uid))
            SELECT pg_advisory_xact_lock(k) FROM keys ORDER BY k
            """, ct);

        var duplicate = await db.AssessmentImports.SingleOrDefaultAsync(
            a => a.OrganizationId == organizationId && a.FileSha256 == fileSha256, ct);
        if (duplicate is not null)
        {
            var duplicateScans = await ScansAsync(organizationId, duplicate.Id, ct);
            await transaction.RollbackAsync(ct);
            return new ImportExecution(ImportExecutionStatus.Duplicate, duplicate, duplicateScans);
        }

        var scanTimes = observations.Select(o => o.ScanTime).Distinct().ToArray();
        var stored = await db.FindingObservations
            .Where(o => o.OrganizationId == organizationId
                && providers.Contains(o.Provider)
                && accounts.Contains(o.AccountUid)
                && scanTimes.Contains(o.ScanTime))
            .Select(o => new StoredObservation
            {
                IdentityHash = o.IdentityHash,
                ScanTime = o.ScanTime,
                Fingerprint = o.Fingerprint,
                FingerprintVersion = o.FingerprintVersion,
                CanonicalContent = o.CanonicalContent,
            })
            .ToListAsync(ct);
        var storedByKey = stored.ToDictionary(
            s => ObservationKey(s.IdentityHash, s.ScanTime), StringComparer.Ordinal);

        var importId = Guid.CreateVersion7();
        var incoming = new List<IncomingObservation>();
        var alreadyKnown = 0;

        foreach (var observation in observations)
        {
            var identity = CanonicalIdentity.For(organizationId, observation);
            var key = ObservationKey(identity.Hash, observation.ScanTime);
            var content = ObservationFingerprint.CanonicalContent(observation);
            var fingerprint = ObservationFingerprint.Compute(content);

            if (storedByKey.TryGetValue(key, out var existing))
            {
                var existingFingerprint = existing.FingerprintVersion == ObservationFingerprint.CurrentVersion
                    ? existing.Fingerprint
                    : ObservationFingerprint.Compute(existing.CanonicalContent, ObservationFingerprint.CurrentVersion);
                if (!existingFingerprint.AsSpan().SequenceEqual(fingerprint))
                {
                    await transaction.RollbackAsync(ct);
                    return new ImportExecution(ImportExecutionStatus.Conflict, Conflict: observation);
                }
                alreadyKnown++;
                continue;
            }

            incoming.Add(new IncomingObservation(observation, identity.Hash, content, fingerprint));
        }

        foreach (var item in incoming)
        {
            db.FindingObservations.Add(new FindingObservation
            {
                OrganizationId = organizationId,
                ImportId = importId,
                IdentityHash = item.IdentityHash,
                Provider = item.Observation.Provider,
                AccountUid = item.Observation.AccountUid,
                CheckId = item.Observation.CheckId,
                Location = item.Observation.Location,
                ResourceUid = item.Observation.ResourceUid,
                ResourceName = item.Observation.ResourceName,
                ScanTime = item.Observation.ScanTime,
                Result = ObservationFingerprint.ResultCode(item.Observation.Result),
                Muted = item.Observation.Muted,
                SeverityId = item.Observation.SeverityId,
                StatusDetail = item.Observation.StatusDetail,
                ResourceType = item.Observation.ResourceType,
                Title = item.Observation.Title,
                Severity = item.Observation.Severity,
                Remediation = item.Observation.Remediation,
                ProwlerFindingUid = item.Observation.ProwlerFindingUid,
                ProwlerScanId = item.Observation.ProwlerScanId,
                ProwlerVersion = item.Observation.ProwlerVersion,
                OcsfVersion = item.Observation.OcsfVersion,
                CanonicalContent = item.CanonicalContent,
                FingerprintVersion = ObservationFingerprint.CurrentVersion,
                Fingerprint = item.Fingerprint,
            });
        }
        if (incoming.Count > 0)
        {
            await db.SaveChangesAsync(ct);
        }

        var counts = await RecomputeFindingsAsync(organizationId, providers, accounts, ct);

        var import = new AssessmentImport
        {
            Id = importId,
            OrganizationId = organizationId,
            FileSha256 = fileSha256,
            FileBytes = file.LongLength,
            ImportedBy = context.UserId,
            ObservationsReceived = observations.Count + read.CollapsedDuplicates,
            ObservationsRecorded = incoming.Count,
            ObservationsAlreadyKnown = alreadyKnown,
            ObservationsCollapsed = read.CollapsedDuplicates,
            FindingsOpened = counts.Opened,
            FindingsReopened = counts.Reopened,
            FindingsFixed = counts.Fixed,
        };
        db.AssessmentImports.Add(import);
        await db.SaveChangesAsync(ct);

        await audit.RecordAsync(
            new AuditEvent(AuditActions.AssessmentImport, AuditOutcome.Success)
            {
                OrganizationId = organizationId,
                ResourceType = "assessment_import",
                ResourceId = import.Id.ToString(),
                Details = new Dictionary<string, string>
                {
                    ["file_sha256"] = fileSha256,
                    ["observations_received"] = import.ObservationsReceived.ToString(),
                    ["observations_recorded"] = import.ObservationsRecorded.ToString(),
                    ["observations_already_known"] = import.ObservationsAlreadyKnown.ToString(),
                    ["observations_collapsed"] = import.ObservationsCollapsed.ToString(),
                    ["findings_opened"] = import.FindingsOpened.ToString(),
                    ["findings_reopened"] = import.FindingsReopened.ToString(),
                    ["findings_fixed"] = import.FindingsFixed.ToString(),
                },
            },
            ct);

        await transaction.CommitAsync(ct);

        var scans = observations
            .GroupBy(o => (o.Provider, o.AccountUid), StringTupleComparer.Instance)
            .Select(g => new ObservationScan(g.Key.Provider, g.Key.AccountUid, g.First().ScanTime))
            .OrderBy(s => s.AccountUid, StringComparer.Ordinal)
            .ToList();

        return new ImportExecution(ImportExecutionStatus.Created, import, scans);
    }

    /// <summary>
    /// Recomputes every finding of the affected accounts from its complete history. The
    /// state is a pure function of the observations, so import order cannot change it.
    /// </summary>
    private async Task<(int Opened, int Reopened, int Fixed)> RecomputeFindingsAsync(
        Guid organizationId, string[] providers, string[] accounts, CancellationToken ct)
    {
        var history = await db.FindingObservations
            .Where(o => o.OrganizationId == organizationId
                && providers.Contains(o.Provider)
                && accounts.Contains(o.AccountUid))
            .Select(o => new HistoryRow
            {
                Id = o.Id,
                IdentityHash = o.IdentityHash,
                Provider = o.Provider,
                AccountUid = o.AccountUid,
                CheckId = o.CheckId,
                Location = o.Location,
                ResourceUid = o.ResourceUid,
                ResourceName = o.ResourceName,
                ScanTime = o.ScanTime,
                Result = o.Result,
                Muted = o.Muted,
                Title = o.Title,
                Severity = o.Severity,
            })
            .ToListAsync(ct);

        var latestScanByAccount = history
            .GroupBy(h => (h.Provider, h.AccountUid), StringTupleComparer.Instance)
            .ToDictionary(g => g.Key, g => g.Max(h => h.ScanTime), StringTupleComparer.Instance);

        var existing = await db.Findings
            .Where(f => f.OrganizationId == organizationId
                && providers.Contains(f.Provider)
                && accounts.Contains(f.AccountUid))
            .ToListAsync(ct);
        var byKey = existing.ToDictionary(f => ObservationKey(f.IdentityHash, null), StringComparer.Ordinal);

        var opened = 0;
        var reopened = 0;
        var fixedCount = 0;

        foreach (var group in history.GroupBy(h => Convert.ToHexString(h.IdentityHash), StringComparer.Ordinal))
        {
            var rows = group.OrderBy(h => h.ScanTime).ToList();
            var state = FindingLifecycle.Derive(rows
                .Select(r => new ObservationFact(r.Id, r.ScanTime, ObservationFingerprint.ParseResult(r.Result), r.Muted))
                .ToArray());
            if (state is null)
            {
                continue;
            }

            var latest = rows[^1];
            var decisive = rows.Single(r => r.Id == state.DecisiveObservationId);
            var key = ObservationKey(latest.IdentityHash, null);
            var reassessed = latestScanByAccount[(latest.Provider, latest.AccountUid)] == latest.ScanTime;

            if (byKey.TryGetValue(key, out var finding))
            {
                var before = finding.Status;
                Apply(finding, latest, decisive.ScanTime, state, reassessed);
                if (before == FindingStatus.Open && finding.Status == FindingStatus.Fixed)
                {
                    fixedCount++;
                }
                else if (before == FindingStatus.Fixed && finding.Status == FindingStatus.Open)
                {
                    reopened++;
                }
            }
            else
            {
                finding = new Finding
                {
                    Id = Guid.CreateVersion7(),
                    OrganizationId = organizationId,
                    IdentityHash = latest.IdentityHash,
                    Provider = latest.Provider,
                    AccountUid = latest.AccountUid,
                    CheckId = latest.CheckId,
                    Location = latest.Location,
                    ResourceUid = latest.ResourceUid,
                    ResourceName = latest.ResourceName,
                    Title = latest.Title,
                    Severity = latest.Severity,
                    Status = state.Status,
                };
                Apply(finding, latest, decisive.ScanTime, state, reassessed);
                db.Findings.Add(finding);
                byKey[key] = finding;
                if (state.Status == FindingStatus.Open)
                {
                    opened++;
                }
            }
        }

        await db.SaveChangesAsync(ct);
        return (opened, reopened, fixedCount);
    }

    private static void Apply(Finding finding, HistoryRow latest, DateTimeOffset decidedAt, FindingState state, bool reassessed)
    {
        finding.Title = latest.Title;
        finding.Severity = latest.Severity;
        finding.Status = state.Status;
        finding.Verification = state.Status == FindingStatus.Fixed ? "scanner_reported" : null;
        finding.Reopened = state.Reopened;
        finding.NeedsReview = state.NeedsReview;
        finding.MutedInSource = state.MutedInSource;
        finding.Reassessed = reassessed;
        finding.OpenSince = state.OpenSince;
        finding.FixedAt = state.FixedAt;
        finding.DecisiveObservationId = state.DecisiveObservationId;
        finding.LatestObservationId = state.LatestObservationId;
        finding.DecidedAt = decidedAt;
        finding.LastObservedAt = latest.ScanTime;
        finding.UpdatedAt = DateTimeOffset.UtcNow;
    }

    private async Task<List<ObservationScan>> ScansAsync(Guid organizationId, Guid importId, CancellationToken ct) =>
        await db.FindingObservations
            .Where(o => o.OrganizationId == organizationId && o.ImportId == importId)
            .GroupBy(o => new { o.Provider, o.AccountUid, o.ScanTime })
            .Select(g => new ObservationScan(g.Key.Provider, g.Key.AccountUid, g.Key.ScanTime))
            .ToListAsync(ct);

    /// <summary>Scan time is part of the observation key; findings ignore it.</summary>
    private static string ObservationKey(byte[] identityHash, DateTimeOffset? scanTime) =>
        scanTime is { } time
            ? $"{Convert.ToHexString(identityHash)}|{time.ToUnixTimeSeconds()}"
            : Convert.ToHexString(identityHash);

    private sealed record IncomingObservation(
        ParsedObservation Observation, byte[] IdentityHash, string CanonicalContent, byte[] Fingerprint);

    private sealed class StoredObservation
    {
        public required byte[] IdentityHash { get; init; }
        public DateTimeOffset ScanTime { get; init; }
        public required byte[] Fingerprint { get; init; }
        public int FingerprintVersion { get; init; }
        public required string CanonicalContent { get; init; }
    }

    private sealed class HistoryRow
    {
        public long Id { get; init; }
        public required byte[] IdentityHash { get; init; }
        public required string Provider { get; init; }
        public required string AccountUid { get; init; }
        public required string CheckId { get; init; }
        public required string Location { get; init; }
        public required string ResourceUid { get; init; }
        public required string ResourceName { get; init; }
        public DateTimeOffset ScanTime { get; init; }
        public required string Result { get; init; }
        public bool Muted { get; init; }
        public required string Title { get; init; }
        public required string Severity { get; init; }
    }

    private sealed class StringTupleComparer : IEqualityComparer<(string Provider, string AccountUid)>
    {
        public static readonly StringTupleComparer Instance = new();

        public bool Equals((string Provider, string AccountUid) x, (string Provider, string AccountUid) y) =>
            StringComparer.Ordinal.Equals(x.Provider, y.Provider)
            && StringComparer.Ordinal.Equals(x.AccountUid, y.AccountUid);

        public int GetHashCode((string Provider, string AccountUid) obj) =>
            HashCode.Combine(StringComparer.Ordinal.GetHashCode(obj.Provider), StringComparer.Ordinal.GetHashCode(obj.AccountUid));
    }
}
