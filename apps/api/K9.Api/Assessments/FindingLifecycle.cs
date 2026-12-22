namespace K9.Api.Assessments;

public enum FindingStatus
{
    Open,
    Fixed,
}

/// <summary>What the lifecycle needs from one stored observation.</summary>
public sealed record ObservationFact(long Id, DateTimeOffset ScanTime, CheckResult Result, bool Muted);

/// <summary>A finding's current state, and the observations that explain it.</summary>
/// <param name="DecisiveObservationId">The latest conclusive observation: the one that decided the status.</param>
/// <param name="OpenSince">Start of the current (or, if fixed, the last) open period.</param>
/// <param name="Reopened">Open again after having been fixed.</param>
/// <param name="NeedsReview">The newest observation is not conclusive (MANUAL, MUTED or a muted PASS).</param>
/// <param name="MutedInSource">The newest observation is muted in Prowler.</param>
public sealed record FindingState(
    FindingStatus Status,
    long DecisiveObservationId,
    long LatestObservationId,
    DateTimeOffset OpenSince,
    DateTimeOffset? FixedAt,
    bool Reopened,
    bool NeedsReview,
    bool MutedInSource);

/// <summary>
/// Derives a finding's state from its complete observation history. A pure function of the
/// set of observations: the order they were imported in never matters.
/// </summary>
public static class FindingLifecycle
{
    /// <summary>
    /// Null when the identity has never failed (a PASS baseline is not a finding). Scan
    /// times must be unique within one history; the database guarantees that.
    /// </summary>
    public static FindingState? Derive(IReadOnlyCollection<ObservationFact> history)
    {
        if (history.Count == 0)
        {
            return null;
        }

        var ordered = history.OrderBy(h => h.ScanTime).ToArray();
        for (var i = 1; i < ordered.Length; i++)
        {
            if (ordered[i].ScanTime == ordered[i - 1].ScanTime)
            {
                throw new ArgumentException(
                    "An identity's observation history must have unique scan times.", nameof(history));
            }
        }

        // A finding exists once the identity has failed at least once, muted or not.
        if (!ordered.Any(h => h.Result == CheckResult.Fail))
        {
            return null;
        }

        var open = false;
        var everFixed = false;
        var openSince = default(DateTimeOffset);
        var fixedAt = default(DateTimeOffset);
        ObservationFact? decisive = null;

        foreach (var fact in ordered)
        {
            // FAIL is conclusive even when muted. Only an unmuted PASS proves a fix.
            var conclusive = fact.Result == CheckResult.Fail
                || (fact.Result == CheckResult.Pass && !fact.Muted);
            if (!conclusive)
            {
                continue;
            }

            decisive = fact;
            if (fact.Result == CheckResult.Fail)
            {
                if (!open)
                {
                    open = true;
                    openSince = fact.ScanTime;
                }
            }
            else if (open)
            {
                open = false;
                fixedAt = fact.ScanTime;
                everFixed = true;
            }
        }

        var latest = ordered[^1];
        var needsReview = latest.Result is CheckResult.Manual or CheckResult.Muted
            || (latest.Result == CheckResult.Pass && latest.Muted);
        var mutedInSource = latest.Muted || latest.Result == CheckResult.Muted;

        return new FindingState(
            open ? FindingStatus.Open : FindingStatus.Fixed,
            decisive!.Id,
            latest.Id,
            openSince,
            open ? null : fixedAt,
            Reopened: open && everFixed,
            NeedsReview: needsReview,
            MutedInSource: mutedInSource);
    }
}
