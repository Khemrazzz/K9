import Link from "next/link";
import { notFound } from "next/navigation";
import { getImports, getOrganization, roleAtLeast } from "@/lib/k9-api";
import { isUuid } from "@/lib/request-guards";
import { ApiUnavailable, Forbidden, NotFound } from "../../../states";
import { OrganizationNav } from "../organization-nav";
import { ImportForm } from "./import-form";

export const metadata = { title: "Scan imports" };

const dateTimeFormat = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "short" });

export default async function ImportsPage({ params }: { params: Promise<{ organizationId: string }> }) {
  const { organizationId } = await params;
  if (!isUuid(organizationId)) {
    notFound();
  }

  const [organization, imports] = await Promise.all([getOrganization(organizationId), getImports(organizationId)]);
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
  if (!imports.ok) {
    return imports.kind === "forbidden" ? <Forbidden /> : <ApiUnavailable />;
  }

  const canImport = roleAtLeast(organization.data.role, "Analyst");
  const items = imports.data.items;

  return (
    <>
      <OrganizationNav organizationId={organizationId} active="imports" />

      <div className="page-header">
        <div>
          <h1>Scan imports</h1>
          <p className="muted">Prowler OCSF exports for this organization, newest first.</p>
        </div>
      </div>

      {canImport ? (
        <section className="card">
          <h2>Import a scan</h2>
          <p className="muted">
            Upload the JSON file written by <code>prowler --output-formats json-ocsf</code>. K9 validates the whole
            file before changing anything.
          </p>
          <ImportForm organizationId={organizationId} />
        </section>
      ) : (
        <section className="card">
          <h2>Import a scan</h2>
          <p className="muted">
            Your role can view import history but not upload scans. Ask an Admin for the Analyst role.
          </p>
        </section>
      )}

      <section className="card">
        <h2>History</h2>
        {items.length === 0 ? (
          <p className="muted">
            No scans have been imported yet.{" "}
            {canImport ? "Import one above to start tracking findings." : ""}
          </p>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Scan date</th>
                  <th>Accounts</th>
                  <th>Observations</th>
                  <th>Findings</th>
                  <th>File</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <div>{item.scans[0] ? dateTimeFormat.format(new Date(item.scans[0].scanTime)) : "—"}</div>
                      <div className="cell-meta">
                        <code>{item.id.slice(0, 8)}</code>
                      </div>
                    </td>
                    <td>
                      {item.scans.map((scan) => (
                        <div key={`${scan.provider}-${scan.accountUid}-${scan.scanTime}`} className="cell-meta">
                          <code>{scan.accountUid}</code>
                          <span>{dateTimeFormat.format(new Date(scan.scanTime))}</span>
                        </div>
                      ))}
                    </td>
                    <td>
                      <div>
                        {item.observations.recorded} new of {item.observations.received}
                      </div>
                      {(item.observations.alreadyKnown > 0 || item.observations.collapsed > 0) && (
                        <div className="cell-meta">
                          {item.observations.alreadyKnown > 0 && <span>{item.observations.alreadyKnown} known</span>}
                          {item.observations.collapsed > 0 && <span>{item.observations.collapsed} collapsed</span>}
                        </div>
                      )}
                    </td>
                    <td>
                      <div className="cell-meta">
                        {item.findings.opened > 0 && <span>{item.findings.opened} opened</span>}
                        {item.findings.reopened > 0 && <span>{item.findings.reopened} reopened</span>}
                        {item.findings.fixed > 0 && <span>{item.findings.fixed} fixed</span>}
                        {item.findings.opened + item.findings.reopened + item.findings.fixed === 0 && (
                          <span>No change</span>
                        )}
                      </div>
                    </td>
                    <td>
                      <code title={item.fileSha256}>{item.fileSha256.slice(0, 12)}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {items.length > 0 && (
        <p className="muted small">
          Looking for current state? See <Link href={`/app/org/${organizationId}/findings`}>findings</Link>.
        </p>
      )}
    </>
  );
}
