using System.Security.Cryptography;
using K9.Api.Audit;
using K9.Api.Data;
using K9.Api.Organizations;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace K9.Api.Assessments;

public sealed record AssessmentImportResponse(
    Guid Id,
    string FileSha256,
    bool Duplicate,
    List<ObservationScan> Scans,
    AssessmentObservationCounts Observations,
    AssessmentFindingCounts Findings);

public sealed record AssessmentObservationCounts(int Received, int Recorded, int AlreadyKnown, int Collapsed);

public sealed record AssessmentFindingCounts(int Opened, int Reopened, int Fixed);

public sealed record AssessmentProblemsResponse(int Status, List<AssessmentProblemItem> Problems, bool Truncated);

/// <summary>
/// Where and why. Conflicts also name the incoming observation's own check, resource and
/// location; nothing else from the file is ever echoed.
/// </summary>
public sealed record AssessmentProblemItem(
    string Code, int? Index, string? Field, string? CheckId, string? ResourceUid, string? Location);

public sealed record AssessmentImportHistoryPage(List<AssessmentImportResponse> Items);

public sealed record AssessmentFindingResponse(
    Guid Id,
    string Provider,
    string AccountUid,
    string CheckId,
    string Location,
    string ResourceUid,
    string ResourceName,
    string Title,
    string Severity,
    FindingStatus Status,
    string? Verification,
    bool Reopened,
    bool NeedsReview,
    bool MutedInSource,
    bool Reassessed,
    DateTimeOffset OpenSince,
    DateTimeOffset? FixedAt,
    DateTimeOffset DecidedAt,
    DateTimeOffset LastObservedAt,
    long DecisiveObservationId);

public sealed record AssessmentFindingPage(List<AssessmentFindingResponse> Items, string? NextCursor);

public sealed record AssessmentObservationResponse(
    long Id,
    Guid ImportId,
    DateTimeOffset ScanTime,
    CheckResult Result,
    bool Muted,
    string StatusDetail,
    string ProwlerFindingUid,
    string? ProwlerScanId,
    string ProwlerVersion);

public sealed record AssessmentFindingDetailResponse(AssessmentFindingResponse Finding, List<AssessmentObservationResponse> Observations);

public static class AssessmentEndpoints
{
    public static IEndpointRouteBuilder MapAssessmentEndpoints(this IEndpointRouteBuilder app)
    {
        var organization = app.MapGroup($"/api/organizations/{{{OrganizationPolicies.RouteValue}:guid}}");

        organization.MapPost("/assessments/prowler/imports", Import)
            .RequireAuthorization(OrganizationPolicies.Analyst);
        organization.MapGet("/assessments/imports", ListImports)
            .RequireAuthorization(OrganizationPolicies.Viewer);
        organization.MapGet("/findings", ListFindings)
            .RequireAuthorization(OrganizationPolicies.Viewer);
        organization.MapGet("/findings/{findingId:guid}", GetFinding)
            .RequireAuthorization(OrganizationPolicies.Viewer);

        return app;
    }

    private static async Task<IResult> Import(
        Guid organizationId,
        HttpRequest request,
        IOptions<AssessmentImportOptions> options,
        AssessmentImportService service,
        AuditLog audit,
        CancellationToken ct)
    {
        if (!request.HasJsonContentType())
        {
            return Results.Problem(
                statusCode: StatusCodes.Status415UnsupportedMediaType,
                detail: "Upload the Prowler OCSF export as application/json.");
        }

        var limits = options.Value;
        if (request.ContentLength is { } declared && declared > limits.MaxFileBytes)
        {
            await AuditFailureAsync(audit, organizationId, ImportProblemCodes.FileTooLarge, ct);
            return TooLarge(limits.MaxFileBytes);
        }

        byte[] file;
        try
        {
            file = await ReadBoundedAsync(request.Body, limits.MaxFileBytes, ct);
        }
        catch (BodyTooLargeException)
        {
            await AuditFailureAsync(audit, organizationId, ImportProblemCodes.FileTooLarge, ct);
            return TooLarge(limits.MaxFileBytes);
        }

        var read = await ProwlerOcsfReader.ReadAsync(new MemoryStream(file), limits, ct);
        if (!read.Succeeded)
        {
            var code = read.Problems[0].Code;
            await AuditFailureAsync(audit, organizationId, code, ct);
            return code == ImportProblemCodes.FileTooLarge
                ? TooLarge(limits.MaxFileBytes)
                : Problems(StatusCodes.Status400BadRequest, read.Problems, read.ProblemsTruncated);
        }

        var fileSha256 = Convert.ToHexStringLower(SHA256.HashData(file));
        var execution = await service.ExecuteAsync(organizationId, file, fileSha256, read, ct);

        switch (execution.Status)
        {
            case ImportExecutionStatus.Duplicate:
                return Results.Ok(ToResponse(execution.Import!, execution.Scans!, duplicate: true));

            case ImportExecutionStatus.Conflict:
                await AuditFailureAsync(audit, organizationId, ImportProblemCodes.ConflictingObservation, ct);
                var conflict = execution.Conflict!;
                return Problems(StatusCodes.Status409Conflict, [new ImportProblem(
                    ImportProblemCodes.ConflictingObservation, conflict.Index, "identity")], truncated: false,
                    conflict);

            default:
                return Results.Created(
                    $"/api/organizations/{organizationId}/assessments/imports/{execution.Import!.Id}",
                    ToResponse(execution.Import, execution.Scans!, duplicate: false));
        }
    }

    private static async Task<IResult> ListFindings(
        Guid organizationId, K9DbContext db, string? status, CancellationToken ct)
    {
        FindingStatus? filter = null;
        if (status is not null)
        {
            filter = status.ToLowerInvariant() switch
            {
                "open" => FindingStatus.Open,
                "fixed" => FindingStatus.Fixed,
                _ => null,
            };
            if (filter is null)
            {
                return Results.ValidationProblem(new Dictionary<string, string[]>
                {
                    ["status"] = ["Must be open or fixed."],
                });
            }
        }

        var query = db.Findings.Where(f => f.OrganizationId == organizationId);
        if (filter is { } wanted)
        {
            query = query.Where(f => f.Status == wanted);
        }

        var rows = await query
            .OrderBy(f => f.AccountUid).ThenBy(f => f.CheckId).ThenBy(f => f.Location)
            .ThenBy(f => f.ResourceUid).ThenBy(f => f.ResourceName)
            .ToListAsync(ct);

        return Results.Ok(new AssessmentFindingPage(rows.Select(ToResponse).ToList(), null));
    }

    private static async Task<IResult> GetFinding(
        Guid organizationId, Guid findingId, K9DbContext db, CancellationToken ct)
    {
        var finding = await db.Findings.SingleOrDefaultAsync(
            f => f.OrganizationId == organizationId && f.Id == findingId, ct);
        if (finding is null)
        {
            return Results.NotFound();
        }

        var observations = await db.FindingObservations
            .Where(o => o.OrganizationId == organizationId && o.IdentityHash == finding.IdentityHash)
            .OrderBy(o => o.ScanTime)
            .Select(o => new AssessmentObservationResponse(
                o.Id, o.ImportId, o.ScanTime, ObservationFingerprint.ParseResult(o.Result), o.Muted,
                o.StatusDetail, o.ProwlerFindingUid, o.ProwlerScanId, o.ProwlerVersion))
            .ToListAsync(ct);

        return Results.Ok(new AssessmentFindingDetailResponse(ToResponse(finding), observations));
    }

    private static async Task<IResult> ListImports(Guid organizationId, K9DbContext db, CancellationToken ct)
    {
        var imports = await db.AssessmentImports
            .Where(a => a.OrganizationId == organizationId)
            .OrderByDescending(a => a.ImportedAt).ThenByDescending(a => a.Id)
            .ToListAsync(ct);
        if (imports.Count == 0)
        {
            return Results.Ok(new AssessmentImportHistoryPage([]));
        }

        var ids = imports.Select(i => i.Id).ToArray();
        var scans = await db.FindingObservations
            .Where(o => o.OrganizationId == organizationId && ids.Contains(o.ImportId))
            .Select(o => new { o.ImportId, o.Provider, o.AccountUid, o.ScanTime })
            .ToListAsync(ct);
        var byImport = scans
            .GroupBy(s => s.ImportId)
            .ToDictionary(
                g => g.Key,
                g => g.DistinctBy(s => (s.Provider, s.AccountUid, s.ScanTime))
                    .Select(s => new ObservationScan(s.Provider, s.AccountUid, s.ScanTime))
                    .ToList());

        return Results.Ok(new AssessmentImportHistoryPage(imports
            .Select(i => ToResponse(i, byImport.GetValueOrDefault(i.Id) ?? [], duplicate: false))
            .ToList()));
    }

    private static AssessmentImportResponse ToResponse(AssessmentImport import, IReadOnlyList<ObservationScan> scans, bool duplicate) =>
        new(
            import.Id,
            import.FileSha256,
            duplicate,
            scans.ToList(),
            new AssessmentObservationCounts(
                import.ObservationsReceived,
                import.ObservationsRecorded,
                import.ObservationsAlreadyKnown,
                import.ObservationsCollapsed),
            new AssessmentFindingCounts(import.FindingsOpened, import.FindingsReopened, import.FindingsFixed));

    private static AssessmentFindingResponse ToResponse(Finding f) =>
        new(
            f.Id, f.Provider, f.AccountUid, f.CheckId, f.Location, f.ResourceUid, f.ResourceName,
            f.Title, f.Severity, f.Status, f.Verification, f.Reopened, f.NeedsReview, f.MutedInSource,
            f.Reassessed, f.OpenSince, f.FixedAt, f.DecidedAt, f.LastObservedAt, f.DecisiveObservationId);

    private static IResult Problems(
        int status, IReadOnlyList<ImportProblem> problems, bool truncated, ParsedObservation? conflict = null) =>
        Results.Json(
            new AssessmentProblemsResponse(
                status,
                problems.Select(p => new AssessmentProblemItem(
                    p.Code,
                    p.Index,
                    p.Field,
                    conflict?.CheckId,
                    conflict?.ResourceUid,
                    conflict?.Location)).ToList(),
                truncated),
            statusCode: status);

    private static IResult TooLarge(long maxBytes) =>
        Results.Problem(
            statusCode: StatusCodes.Status413PayloadTooLarge,
            detail: $"The upload is larger than the {maxBytes}-byte import limit.");

    private static Task AuditFailureAsync(AuditLog audit, Guid organizationId, string reason, CancellationToken ct) =>
        audit.TryRecordAsync(
            new AuditEvent(AuditActions.AssessmentImport, AuditOutcome.Failure)
            {
                OrganizationId = organizationId,
                ResourceType = "assessment_import",
                Details = new Dictionary<string, string> { ["reason"] = reason },
            },
            ct);

    /// <summary>Copies at most <paramref name="maxBytes"/> + 1 bytes, so an oversized body stops early.</summary>
    private static async Task<byte[]> ReadBoundedAsync(Stream body, long maxBytes, CancellationToken ct)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[64 * 1024];
        long total = 0;

        while (true)
        {
            var wanted = (int)Math.Min(chunk.Length, maxBytes - total + 1);
            var read = await body.ReadAsync(chunk.AsMemory(0, wanted), ct);
            if (read == 0)
            {
                return buffer.ToArray();
            }

            total += read;
            if (total > maxBytes)
            {
                throw new BodyTooLargeException();
            }
            buffer.Write(chunk, 0, read);
        }
    }

    private sealed class BodyTooLargeException : Exception;
}
