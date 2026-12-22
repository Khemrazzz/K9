import Link from "next/link";
import { notFound } from "next/navigation";
import { getFinding, getOrganization, type CheckResult } from "@/lib/k9-api";
import { isUuid } from "@/lib/request-guards";
import { ApiUnavailable, Forbidden, NotFound } from "../../../../states";
import { OrganizationNav } from "../../organization-nav";

export const metadata = { title: "Finding" };

const dateTimeFormat = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short" });

/** Prowler's own spelling, so the evidence trail matches exported files and check docs. */
const resultLabel: Record<CheckResult, string> = {
  Pass: "PASS",
  Fail: "FAIL",
  Manual: "MANUAL",
  Muted: "MUTED",
};

export default async function FindingPage({
  params,
}: {
  params: Promise<{ organizationId: string; findingId: string }>;
}) {
  const { organizationId, findingId } = await params;
  if (!isUuid(organizationId) || !isUuid(findingId)) {
    notFound();
  }

  const [organization, detail] = await Promise.all([getOrganization(organizationId), getFinding(organizationId, findingId)]);
  if (!organization.ok) {
    switch (organization.kind) {
      case "forbidden":
        return <Forbidden />;
      case "not-found":
        return <NotFound />;
      default:
        return <ApiUnavailable />;
    }
  }
  if (!detail.ok) {
    switch (detail.kind) {
      case "forbidden":
        return <Forbidden />;
      case "not-found":
        return (
          <section className="card" role="alert">
            <h1>Finding not found</h1>
            <p className="muted">It may belong to another organization, or no longer exist.</p>
            <div className="actions">
              <Link className="button" href={`/app/org/${organizationId}/findings`}>
                Back to findings
              </Link>
            </div>
          </section>
        );
      default:
        return <ApiUnavailable />;
    }
  }

  const { finding, observations } = detail.data;

  return (
    <>
      <OrganizationNav organizationId={organizationId} active="findings" />

      <p className="muted small">
        <Link href={`/app/org/${organizationId}/findings`}>Back to findings</Link>
      </p>

      <div className="page-header">
        <div>
          <h1>{finding.title || finding.checkId}</h1>
          <p className="muted">
            <code>{finding.checkId}</code>
          </p>
        </div>
        <span className={`status ${finding.status === "Open" ? "open" : "fixed"}`}>{finding.status}</span>
      </div>

      <section className="card">
        <h2>Details</h2>
        <dl className="facts">
          <dt>Resource</dt>
          <dd>{finding.resourceName || "—"}</dd>
          <dt>Resource ID</dt>
          <dd>
            <code>{finding.resourceUid}</code>
          </dd>
          <dt>Account</dt>
          <dd>
            <code>{finding.accountUid}</code>
          </dd>
          <dt>Location</dt>
          <dd>{finding.location}</dd>
          <dt>Severity</dt>
          <dd>{finding.severity || "—"}</dd>
          <dt>Open since</dt>
          <dd>{dateTimeFormat.format(new Date(finding.openSince))}</dd>
          {finding.fixedAt && (
            <>
              <dt>Fixed at</dt>
              <dd>{dateTimeFormat.format(new Date(finding.fixedAt))}</dd>
            </>
          )}
          <dt>Last observed</dt>
          <dd>{dateTimeFormat.format(new Date(finding.lastObservedAt))}</dd>
          <dt>Decision made</dt>
          <dd>{dateTimeFormat.format(new Date(finding.decidedAt))}</dd>
          <dt>How fixed</dt>
          <dd>
            {finding.verification === "scanner_reported"
              ? "Reported fixed by the imported Prowler scan. K9 has not independently verified the resource."
              : "Not fixed."}
          </dd>
        </dl>

        {(finding.reopened || finding.needsReview || finding.mutedInSource || !finding.reassessed) && (
          <ul className="cell-meta">
            {finding.reopened && <li>This finding failed again after being fixed.</li>}
            {finding.needsReview && (
              <li>The newest observation is not conclusive, so the previous decision still stands.</li>
            )}
            {finding.mutedInSource && <li>Prowler muted the newest observation.</li>}
            {!finding.reassessed && (
              <li>The account has a newer scan that did not include this resource. The finding stays as it was.</li>
            )}
          </ul>
        )}
      </section>

      <section className="card">
        <h2>Evidence</h2>
        <p className="muted small">
          Every observation K9 stored for this resource, oldest first. Only a newer, unmuted PASS fixes the finding.
          Nothing here can be edited or deleted.
        </p>
        {observations.length === 0 ? (
          <p className="muted">No observations were stored for this finding.</p>
        ) : (
          <ol className="timeline">
            {observations.map((observation) => (
              <li key={observation.id} className={`timeline-item ${resultTone(observation.result)}`}>
                <div className="timeline-head">
                  <span className={`status ${resultTone(observation.result)}`}>{resultLabel[observation.result]}</span>
                  <time dateTime={observation.scanTime}>{dateTimeFormat.format(new Date(observation.scanTime))}</time>
                  {observation.muted && <span className="badge">Muted in Prowler</span>}
                </div>
                <p>{observation.statusDetail || "The scan reported no detail for this resource."}</p>
                <dl className="facts compact">
                  <dt>Prowler finding</dt>
                  <dd>
                    <code>{observation.prowlerFindingUid}</code>
                  </dd>
                  <dt>Import</dt>
                  <dd>
                    <code>{observation.importId}</code>
                  </dd>
                  <dt>Prowler version</dt>
                  <dd>{observation.prowlerVersion}</dd>
                </dl>
              </li>
            ))}
          </ol>
        )}
        <p className="muted small">
          See the <Link href={`/app/org/${organizationId}/imports`}>scan imports</Link> for provenance.
        </p>
      </section>
    </>
  );
}

function resultTone(result: CheckResult): string {
  switch (result) {
    case "Pass":
      return "pass";
    case "Fail":
      return "fail";
    case "Manual":
      return "manual";
    case "Muted":
      return "muted";
  }
}
