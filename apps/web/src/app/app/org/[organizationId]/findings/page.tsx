import Link from "next/link";
import { notFound } from "next/navigation";
import { severityTone } from "@/lib/assessments";
import { getFindings, getOrganization, roleAtLeast } from "@/lib/k9-api";
import { isUuid } from "@/lib/request-guards";
import { ApiUnavailable, Forbidden, NotFound } from "../../../states";
import { OrganizationNav } from "../organization-nav";

export const metadata = { title: "Findings" };

const dateTimeFormat = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short" });

type Filter = "all" | "open" | "fixed";

export default async function FindingsPage({
  params,
  searchParams,
}: {
  params: Promise<{ organizationId: string }>;
  searchParams: Promise<{ status?: string | string[] }>;
}) {
  const { organizationId } = await params;
  if (!isUuid(organizationId)) {
    notFound();
  }

  const requested = (await searchParams).status;
  const filter: Filter = requested === "open" ? "open" : requested === "fixed" ? "fixed" : "all";

  // The API decides what this user may see. Findings are small enough to filter here so
  // the counts and the list always agree.
  const [organization, findings] = await Promise.all([getOrganization(organizationId), getFindings(organizationId)]);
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
  if (!findings.ok) {
    return findings.kind === "forbidden" ? <Forbidden /> : <ApiUnavailable />;
  }

  const canImport = roleAtLeast(organization.data.role, "Analyst");
  const items = findings.data.items;
  const openCount = items.filter((f) => f.status === "Open").length;
  const fixedCount = items.length - openCount;
  const visible = filter === "open" ? items.filter((f) => f.status === "Open") : filter === "fixed" ? items.filter((f) => f.status === "Fixed") : items;

  return (
    <>
      <OrganizationNav organizationId={organizationId} active="findings" />

      <div className="page-header">
        <div>
          <h1>Findings</h1>
          <p className="muted">
            {openCount} open, {fixedCount} fixed.
          </p>
        </div>
        {canImport && (
          <Link className="button" href={`/app/org/${organizationId}/imports`}>
            Import a scan
          </Link>
        )}
      </div>

      <nav className="filters" aria-label="Finding status">
        <Link href={`/app/org/${organizationId}/findings`} aria-current={filter === "all" ? "page" : undefined}>
          All
        </Link>
        <Link
          href={`/app/org/${organizationId}/findings?status=open`}
          aria-current={filter === "open" ? "page" : undefined}
        >
          Open ({openCount})
        </Link>
        <Link
          href={`/app/org/${organizationId}/findings?status=fixed`}
          aria-current={filter === "fixed" ? "page" : undefined}
        >
          Fixed ({fixedCount})
        </Link>
      </nav>

      <section className="card">
        {visible.length === 0 ? (
          <EmptyFindings filter={filter} canImport={canImport} organizationId={organizationId} />
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Finding</th>
                  <th>Status</th>
                  <th>Severity</th>
                  <th>Resource</th>
                  <th>Account</th>
                  <th>Location</th>
                  <th>Last observed</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((finding) => (
                  <tr key={finding.id} className={`finding-row ${severityTone(finding.severity)}`}>
                    <td>
                      <Link className="cell-title" href={`/app/org/${organizationId}/findings/${finding.id}`}>
                        {finding.title || finding.checkId}
                      </Link>
                      <div className="cell-meta">
                        <code>{finding.checkId}</code>
                        {finding.needsReview && <span className="badge warn">Needs review</span>}
                        {finding.reopened && <span className="badge">Reopened</span>}
                        {finding.mutedInSource && <span className="badge">Muted in Prowler</span>}
                      </div>
                    </td>
                    <td>
                      <span className={`status ${finding.status === "Open" ? "open" : "fixed"}`}>{finding.status}</span>
                    </td>
                    <td>{finding.severity || "—"}</td>
                    <td>{finding.resourceName || finding.resourceUid}</td>
                    <td>
                      <code>{finding.accountUid}</code>
                    </td>
                    <td>{finding.location}</td>
                    <td>{dateTimeFormat.format(new Date(finding.lastObservedAt))}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

function EmptyFindings({
  filter,
  canImport,
  organizationId,
}: {
  filter: Filter;
  canImport: boolean;
  organizationId: string;
}) {
  if (filter === "open") {
    return (
      <p className="muted">
        No open findings. Every imported failure has been fixed.{" "}
        <Link href={`/app/org/${organizationId}/findings`}>Show all findings</Link>.
      </p>
    );
  }
  if (filter === "fixed") {
    return (
      <p className="muted">
        No fixed findings yet. A finding becomes fixed when a newer Prowler scan passes the same check on the same
        resource.
      </p>
    );
  }
  return (
    <p className="muted">
      No findings yet.{" "}
      {canImport ? (
        <>
          <Link href={`/app/org/${organizationId}/imports`}>Import a Prowler scan</Link> to open findings for failed
          checks.
        </>
      ) : (
        "An Analyst can import a Prowler scan to populate this list."
      )}
    </p>
  );
}
