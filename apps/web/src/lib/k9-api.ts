import "server-only";
import type { ImportProblem } from "./assessments";
import { callApi } from "./dal";

// Typed calls to the K9 API. Shapes mirror apps/api/K9.Api/Organizations/OrganizationEndpoints.cs.

export const ROLES = ["Viewer", "Analyst", "Admin", "Owner"] as const;
export type Role = (typeof ROLES)[number];

export type Organization = { id: string; name: string; createdAt: string; role: Role };
export type Member = { userId: string; email: string | null; displayName: string | null; role: Role; joinedAt: string };
export type Me = { id: string; email: string | null; displayName: string | null; organizations: Organization[] };

export const getMe = () => callApi<Me>("/api/me");

export const getOrganization = (organizationId: string) =>
  callApi<Organization>(`/api/organizations/${encodeURIComponent(organizationId)}`);

export const getMembers = (organizationId: string) =>
  callApi<Member[]>(`/api/organizations/${encodeURIComponent(organizationId)}/members`);

export const createOrganization = (name: string) =>
  callApi<Organization>("/api/organizations", { method: "POST", body: { name } });

export const addMember = (organizationId: string, email: string, role: Role) =>
  callApi<Member>(`/api/organizations/${encodeURIComponent(organizationId)}/members`, {
    method: "POST",
    body: { email, role },
  });

export function roleAtLeast(role: Role, minimum: Role): boolean {
  return ROLES.indexOf(role) >= ROLES.indexOf(minimum);
}

// Prowler import and findings. Shapes mirror apps/api/K9.Api/Assessments/AssessmentEndpoints.cs.

export type FindingStatus = "Open" | "Fixed";
export type CheckResult = "Pass" | "Fail" | "Manual" | "Muted";

export type Finding = {
  id: string;
  provider: string;
  accountUid: string;
  checkId: string;
  location: string;
  resourceUid: string;
  resourceName: string;
  title: string;
  severity: string;
  status: FindingStatus;
  verification: string | null;
  reopened: boolean;
  needsReview: boolean;
  mutedInSource: boolean;
  reassessed: boolean;
  openSince: string;
  fixedAt: string | null;
  decidedAt: string;
  lastObservedAt: string;
  decisiveObservationId: number;
};

export type FindingPage = { items: Finding[]; nextCursor: string | null };

export type Observation = {
  id: number;
  importId: string;
  scanTime: string;
  result: CheckResult;
  muted: boolean;
  statusDetail: string;
  prowlerFindingUid: string;
  prowlerScanId: string | null;
  prowlerVersion: string;
};

export type FindingDetail = { finding: Finding; observations: Observation[] };

export type ImportScan = { provider: string; accountUid: string; scanTime: string };

export type AssessmentImport = {
  id: string;
  fileSha256: string;
  duplicate: boolean;
  scans: ImportScan[];
  observations: { received: number; recorded: number; alreadyKnown: number; collapsed: number };
  findings: { opened: number; reopened: number; fixed: number };
};

export type ImportHistory = { items: AssessmentImport[] };

export type ImportProblems = { problems?: ImportProblem[]; truncated?: boolean };

export const getFindings = (organizationId: string, status?: "open" | "fixed") =>
  callApi<FindingPage>(
    `/api/organizations/${encodeURIComponent(organizationId)}/findings${status ? `?status=${status}` : ""}`,
  );

export const getFinding = (organizationId: string, findingId: string) =>
  callApi<FindingDetail>(
    `/api/organizations/${encodeURIComponent(organizationId)}/findings/${encodeURIComponent(findingId)}`,
  );

export const getImports = (organizationId: string) =>
  callApi<ImportHistory>(`/api/organizations/${encodeURIComponent(organizationId)}/assessments/imports`);

/** Uploads the raw OCSF file. The API validates and authorizes the import. */
export const importProwler = (organizationId: string, file: ArrayBuffer) =>
  callApi<AssessmentImport>(`/api/organizations/${encodeURIComponent(organizationId)}/assessments/prowler/imports`, {
    method: "POST",
    raw: { data: file, contentType: "application/json" },
  });
