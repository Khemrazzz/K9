using System.Text.Json;
using System.Text.RegularExpressions;
using System.Text.Unicode;

namespace K9.Api.Assessments;

/// <summary>
/// Reads and validates a Prowler OCSF file. The raw upload is bounded by
/// <see cref="AssessmentImportOptions.MaxFileBytes"/> before it is parsed, and every finding
/// is validated on its own so one bad finding rejects the whole file with a bounded report.
/// </summary>
public static partial class ProwlerOcsfReader
{
    [GeneratedRegex("^[a-z0-9_]{1,128}$")]
    private static partial Regex CheckIdPattern();

    [GeneratedRegex("^[0-9]{12}$")]
    private static partial Regex AwsAccountPattern();

    [GeneratedRegex("^(global|[a-z]{2}(-[a-z]+)+-[0-9]+)$")]
    private static partial Regex AwsLocationPattern();

    /// <summary>
    /// Validates the whole file. Returns observations only if every finding is valid;
    /// otherwise the (bounded) problems. Identical in-file duplicates are collapsed;
    /// contradictory ones are a problem.
    /// </summary>
    public static async Task<ReadResult> ReadAsync(
        Stream utf8Json, AssessmentImportOptions limits, CancellationToken cancellationToken = default)
    {
        byte[] file;
        try
        {
            file = await ReadBoundedAsync(utf8Json, limits.MaxFileBytes, cancellationToken);
        }
        catch (FileTooLargeException)
        {
            return Failed(ImportProblemCodes.FileTooLarge);
        }

        // System.Text.Json accepts invalid UTF-8 bytes inside strings by replacement.
        // The contract says the file is UTF-8, so reject it instead of importing mojibake.
        if (!Utf8.IsValid(file))
        {
            return Failed(ImportProblemCodes.MalformedJson);
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(file, new JsonDocumentOptions
            {
                MaxDepth = ProwlerOcsfContract.MaxJsonDepth,
            });
        }
        catch (JsonException)
        {
            return Failed(ImportProblemCodes.MalformedJson);
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Array)
            {
                return Failed(ImportProblemCodes.NotAnArray);
            }

            var count = root.GetArrayLength();
            if (count == 0)
            {
                return Failed(ImportProblemCodes.NoObservations);
            }
            if (count > limits.MaxObservations)
            {
                return Failed(ImportProblemCodes.TooManyObservations);
            }

            var problems = new List<ImportProblem>();
            var truncated = false;
            void Report(ImportProblem problem)
            {
                if (problems.Count < ProwlerOcsfContract.MaxProblemsReported)
                {
                    problems.Add(problem);
                }
                else
                {
                    truncated = true;
                }
            }

            var observations = new List<ParsedObservation>();
            var byIdentity = new Dictionary<string, ParsedObservation>(StringComparer.Ordinal);
            var scanTimeByAccount = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
            var collapsed = 0;
            var index = 0;

            foreach (var element in root.EnumerateArray())
            {
                var (observation, problem) = Parse(element, index);
                if (problem is not null)
                {
                    Report(problem);
                    index++;
                    continue;
                }

                if (scanTimeByAccount.TryGetValue(observation!.AccountUid, out var scanTime))
                {
                    if (scanTime != observation.ScanTime)
                    {
                        Report(new ImportProblem(ImportProblemCodes.MixedScanTimes, index, "time"));
                        index++;
                        continue;
                    }
                }
                else
                {
                    scanTimeByAccount[observation.AccountUid] = observation.ScanTime;
                }

                var identity = CanonicalIdentity.For(Guid.Empty, observation).CanonicalKey;
                if (byIdentity.TryGetValue(identity, out var first))
                {
                    if (SameEvidence(first, observation))
                    {
                        collapsed++;
                    }
                    else
                    {
                        Report(new ImportProblem(ImportProblemCodes.InFileConflict, index, "identity"));
                    }
                }
                else
                {
                    byIdentity[identity] = observation;
                    observations.Add(observation);
                }

                index++;
            }

            if (problems.Count > 0)
            {
                return new ReadResult([], problems, truncated, 0);
            }
            return new ReadResult(observations, [], false, collapsed);
        }
    }

    private static bool SameEvidence(ParsedObservation left, ParsedObservation right) =>
        ObservationFingerprint.Compute(ObservationFingerprint.CanonicalContent(left))
            .AsSpan()
            .SequenceEqual(ObservationFingerprint.Compute(ObservationFingerprint.CanonicalContent(right)));

    private static ReadResult Failed(string code, int? index = null) =>
        new([], [new ImportProblem(code, index)]);

    /// <summary>Copies at most <paramref name="maxBytes"/> + 1 bytes, so an oversized upload stops early.</summary>
    private static async Task<byte[]> ReadBoundedAsync(Stream stream, long maxBytes, CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[64 * 1024];
        long total = 0;

        while (true)
        {
            var wanted = (int)Math.Min(chunk.Length, maxBytes - total + 1);
            var read = await stream.ReadAsync(chunk.AsMemory(0, wanted), cancellationToken);
            if (read == 0)
            {
                return buffer.ToArray();
            }

            total += read;
            if (total > maxBytes)
            {
                throw new FileTooLargeException();
            }
            buffer.Write(chunk, 0, read);
        }
    }

    private sealed class FileTooLargeException : Exception;

    // ---- One finding ---------------------------------------------------------------------

    private static (ParsedObservation? Observation, ImportProblem? Problem) Parse(JsonElement finding, int index)
    {
        if (finding.ValueKind != JsonValueKind.Object)
        {
            return Fail(ImportProblemCodes.InvalidField, index, "finding");
        }

        // ---- Producer and schema ----
        if (!TryObject(finding, "metadata", out var metadata))
        {
            return Fail(ImportProblemCodes.MissingField, index, "metadata");
        }
        if (!TryObject(metadata, "product", out var product))
        {
            return Fail(ImportProblemCodes.MissingField, index, "metadata.product");
        }
        if (!TryString(product, "uid", out var productUid))
        {
            return Fail(ImportProblemCodes.MissingField, index, "metadata.product.uid");
        }
        if (!TryString(product, "version", out var prowlerVersion))
        {
            return Fail(ImportProblemCodes.MissingField, index, "metadata.product.version");
        }
        if (productUid != "prowler" || !ProwlerOcsfContract.ProwlerVersions.Contains(prowlerVersion))
        {
            return Fail(ImportProblemCodes.UnsupportedProwlerVersion, index, "metadata.product.version");
        }
        if (!TryString(metadata, "version", out var ocsfVersion))
        {
            return Fail(ImportProblemCodes.MissingField, index, "metadata.version");
        }
        if (!ProwlerOcsfContract.OcsfVersions.Contains(ocsfVersion))
        {
            return Fail(ImportProblemCodes.UnsupportedOcsfVersion, index, "metadata.version");
        }
        if (!finding.TryGetProperty("class_uid", out var classUid)
            || classUid.ValueKind == JsonValueKind.Null)
        {
            return Fail(ImportProblemCodes.MissingField, index, "class_uid");
        }
        if (!TryInt32(classUid, out var classValue))
        {
            return Fail(ImportProblemCodes.InvalidField, index, "class_uid");
        }
        if (classValue != ProwlerOcsfContract.DetectionFindingClassUid)
        {
            return Fail(ImportProblemCodes.UnsupportedClass, index, "class_uid");
        }

        // ---- Check identity ----
        if (!TryString(metadata, "event_code", out var checkId))
        {
            return Fail(ImportProblemCodes.MissingField, index, "metadata.event_code");
        }
        if (!TryObject(finding, "finding_info", out var findingInfo))
        {
            return Fail(ImportProblemCodes.MissingField, index, "finding_info");
        }
        if (!TryObject(findingInfo, "analytic", out var analytic)
            || !TryString(analytic, "uid", out var analyticUid))
        {
            return Fail(ImportProblemCodes.MissingField, index, "finding_info.analytic.uid");
        }
        if (checkId != analyticUid)
        {
            return Fail(ImportProblemCodes.CheckIdMismatch, index, "metadata.event_code");
        }
        if (!CheckIdPattern().IsMatch(checkId))
        {
            return Fail(ImportProblemCodes.InvalidField, index, "metadata.event_code");
        }

        // ---- Resource ----
        if (!finding.TryGetProperty("resources", out var resources)
            || resources.ValueKind != JsonValueKind.Array
            || resources.GetArrayLength() != 1)
        {
            return Fail(ImportProblemCodes.ResourceCount, index, "resources");
        }
        var resource = resources[0];
        if (resource.ValueKind != JsonValueKind.Object)
        {
            return Fail(ImportProblemCodes.InvalidField, index, "resources[0]");
        }
        if (!TryString(resource, "uid", out var resourceUid))
        {
            return Fail(ImportProblemCodes.MissingField, index, "resources[0].uid");
        }
        if (resourceUid.Length > ProwlerOcsfContract.MaxResourceUidLength)
        {
            return Fail(ImportProblemCodes.InvalidField, index, "resources[0].uid");
        }
        if (!TryString(resource, "name", out var resourceName))
        {
            return Fail(ImportProblemCodes.MissingField, index, "resources[0].name");
        }
        if (resourceName.Length > ProwlerOcsfContract.MaxResourceNameLength)
        {
            return Fail(ImportProblemCodes.InvalidField, index, "resources[0].name");
        }

        // ---- Provider and account ----
        // The provider is checked first: an unsupported provider's identifier formats are
        // not AWS-shaped, and reporting "bad account" would be misleading.
        if (!TryObject(finding, "cloud", out var cloud))
        {
            return Fail(ImportProblemCodes.MissingField, index, "cloud");
        }
        if (!TryString(cloud, "provider", out var provider))
        {
            return Fail(ImportProblemCodes.MissingField, index, "cloud.provider");
        }
        if (!ProwlerOcsfContract.Providers.Contains(provider))
        {
            return Fail(ImportProblemCodes.UnsupportedProvider, index, "cloud.provider");
        }
        if (!finding.TryGetProperty("unmapped", out var unmapped)
            || unmapped.ValueKind != JsonValueKind.Object
            || !TryString(unmapped, "provider", out var unmappedProvider))
        {
            return Fail(ImportProblemCodes.MissingField, index, "unmapped.provider");
        }
        if (unmappedProvider != provider)
        {
            return Fail(ImportProblemCodes.ProviderMismatch, index, "unmapped.provider");
        }
        if (!TryObject(cloud, "account", out var account)
            || !TryString(account, "uid", out var accountUid))
        {
            return Fail(ImportProblemCodes.MissingField, index, "cloud.account.uid");
        }
        if (!AwsAccountPattern().IsMatch(accountUid))
        {
            return Fail(ImportProblemCodes.InvalidField, index, "cloud.account.uid");
        }

        // ---- Location ----
        if (!TryString(resource, "region", out var location))
        {
            return Fail(ImportProblemCodes.MissingField, index, "resources[0].region");
        }
        if (!TryString(cloud, "region", out var cloudRegion))
        {
            return Fail(ImportProblemCodes.MissingField, index, "cloud.region");
        }
        if (location != cloudRegion)
        {
            return Fail(ImportProblemCodes.LocationMismatch, index, "cloud.region");
        }
        if (!AwsLocationPattern().IsMatch(location))
        {
            return Fail(ImportProblemCodes.InvalidField, index, "resources[0].region");
        }

        // ---- Result and scan time ----
        if (!TryString(finding, "status_code", out var statusCode))
        {
            return Fail(ImportProblemCodes.MissingField, index, "status_code");
        }
        var result = statusCode switch
        {
            "PASS" => CheckResult.Pass,
            "FAIL" => CheckResult.Fail,
            "MANUAL" => CheckResult.Manual,
            "MUTED" => CheckResult.Muted,
            _ => (CheckResult?)null,
        };
        if (result is null)
        {
            return Fail(ImportProblemCodes.UnknownResult, index, "status_code");
        }

        var muted = false;
        if (finding.TryGetProperty("status_id", out var statusId) && statusId.ValueKind != JsonValueKind.Null)
        {
            if (!TryInt32(statusId, out var statusValue))
            {
                return Fail(ImportProblemCodes.InvalidField, index, "status_id");
            }
            muted = statusValue == ProwlerOcsfContract.SuppressedStatusId;
        }

        if (!finding.TryGetProperty("time", out var time) || time.ValueKind == JsonValueKind.Null)
        {
            return Fail(ImportProblemCodes.MissingField, index, "time");
        }
        if (time.ValueKind != JsonValueKind.Number || !time.TryGetInt64(out var seconds) || seconds < 0)
        {
            return Fail(ImportProblemCodes.InvalidField, index, "time");
        }

        // ---- Evidence and display fields ----
        var statusDetail = "";
        if (finding.TryGetProperty("status_detail", out var detail) && detail.ValueKind != JsonValueKind.Null)
        {
            if (detail.ValueKind != JsonValueKind.String)
            {
                return Fail(ImportProblemCodes.InvalidField, index, "status_detail");
            }
            statusDetail = detail.GetString()!;
            if (statusDetail.Length > ProwlerOcsfContract.MaxStatusDetailLength)
            {
                statusDetail = statusDetail[..ProwlerOcsfContract.MaxStatusDetailLength];
            }
        }

        var severityId = 0;
        if (finding.TryGetProperty("severity_id", out var severity) && severity.ValueKind != JsonValueKind.Null)
        {
            if (!TryInt32(severity, out severityId))
            {
                return Fail(ImportProblemCodes.InvalidField, index, "severity_id");
            }
        }

        string? remediation = null;
        if (TryObject(finding, "remediation", out var remediationElement)
            && TryString(remediationElement, "desc", out var remediationText))
        {
            remediation = remediationText;
        }
        var prowlerScanId = TryString(unmapped, "scan_id", out var scanIdText) ? scanIdText : null;

        var observation = new ParsedObservation
        {
            Index = index,
            Provider = provider,
            AccountUid = accountUid,
            CheckId = checkId,
            Location = location,
            ResourceUid = resourceUid,
            ResourceName = resourceName,
            ScanTime = DateTimeOffset.FromUnixTimeSeconds(seconds),
            Result = result.Value,
            Muted = muted,
            SeverityId = severityId,
            StatusDetail = statusDetail,
            ResourceType = OptionalString(resource, "type"),
            Title = OptionalString(findingInfo, "title"),
            Severity = OptionalString(finding, "severity"),
            Remediation = remediation,
            ProwlerFindingUid = OptionalString(findingInfo, "uid"),
            ProwlerScanId = prowlerScanId,
            ProwlerVersion = prowlerVersion,
            OcsfVersion = ocsfVersion,
        };
        return (observation, null);
    }

    private static (ParsedObservation? Observation, ImportProblem? Problem) Fail(string code, int index, string field) =>
        (null, new ImportProblem(code, index, field));

    private static bool TryObject(JsonElement parent, string name, out JsonElement value)
    {
        value = default;
        return parent.ValueKind == JsonValueKind.Object
            && parent.TryGetProperty(name, out value)
            && value.ValueKind == JsonValueKind.Object;
    }

    private static bool TryString(JsonElement parent, string name, out string value)
    {
        if (parent.ValueKind == JsonValueKind.Object
            && parent.TryGetProperty(name, out var element)
            && element.ValueKind == JsonValueKind.String)
        {
            value = element.GetString()!;
            return true;
        }
        value = "";
        return false;
    }

    private static bool TryInt32(JsonElement element, out int value)
    {
        value = 0;
        return element.ValueKind == JsonValueKind.Number && element.TryGetInt32(out value);
    }

    /// <summary>A missing or null display field reads as empty; a wrongly typed one is ignored.</summary>
    private static string OptionalString(JsonElement parent, string name) =>
        TryString(parent, name, out var value) ? value : "";
}
