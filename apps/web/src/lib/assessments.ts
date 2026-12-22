// Pure helpers for the Prowler import and findings UI. Kept free of server-only imports so
// the copy and labels can be unit tested.

/** Matches the API default (`Assessments:Import:MaxFileBytes`). The API remains authoritative. */
export const MAX_IMPORT_BYTES = 64 * 1024 * 1024;

/** A rejection reason from the API. Never the finding's content. */
export type ImportProblem = {
  code: string;
  index: number | null;
  field: string | null;
  checkId: string | null;
  resourceUid: string | null;
  location: string | null;
};

const PROBLEM_MESSAGES: Record<string, string> = {
  malformed_json: "The file is not valid JSON.",
  not_an_array: "The file must be a JSON array of Prowler findings.",
  no_observations: "The file contains no findings.",
  file_too_large: "The file is larger than the import limit.",
  too_many_observations: "The file contains more findings than one import allows.",
  missing_field: "A required field is missing.",
  invalid_field: "A field has an invalid value.",
  unsupported_class: "Only OCSF detection findings are accepted.",
  unsupported_prowler_version: "Only Prowler 5.44.0 exports are accepted.",
  unsupported_ocsf_version: "Only OCSF 1.5.0 exports are accepted.",
  unsupported_provider: "Only AWS findings are accepted.",
  provider_mismatch: "The file's provider fields disagree.",
  check_id_mismatch: "The findings disagree about which check they belong to.",
  resource_count: "Each finding must describe exactly one resource.",
  location_mismatch: "The finding's region fields disagree.",
  unknown_result: "A result is not PASS, FAIL, MANUAL or MUTED.",
  mixed_scan_times: "One account has more than one scan time in the file.",
  in_file_conflict: "The same finding appears twice with different evidence.",
  conflicting_observation: "This scan contradicts evidence K9 already stored.",
};

export function describeImportProblem(code: string): string {
  return PROBLEM_MESSAGES[code] ?? "The file was rejected.";
}

export function formatProblem(problem: ImportProblem): string {
  const where = problem.index === null ? "" : `Finding ${problem.index + 1}: `;
  const field = problem.field ? ` (${problem.field})` : "";
  const resource = problem.resourceUid ? ` — ${problem.resourceUid}` : "";
  return `${where}${describeImportProblem(problem.code)}${field}${resource}`;
}

export function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    const mb = bytes / (1024 * 1024);
    return `${Number.isInteger(mb) ? mb : mb.toFixed(1)} MB`;
  }
  if (bytes >= 1024) {
    const kb = bytes / 1024;
    return `${Number.isInteger(kb) ? kb : kb.toFixed(1)} KB`;
  }
  return `${bytes} bytes`;
}

/** The console accepts JSON files; the API decides whether the contents are a valid export. */
export function hasJsonExtension(fileName: string): boolean {
  return fileName.toLowerCase().endsWith(".json");
}

export type SeverityTone = "danger" | "warn" | "neutral";

export function severityTone(severity: string): SeverityTone {
  switch (severity.trim().toLowerCase()) {
    case "critical":
    case "high":
      return "danger";
    case "medium":
      return "warn";
    default:
      return "neutral";
  }
}

export type ImportSummary = {
  duplicate: boolean;
  observations: { received: number; recorded: number; alreadyKnown: number; collapsed: number };
  findings: { opened: number; reopened: number; fixed: number };
};

export function importSuccessMessage(imported: ImportSummary): string {
  if (imported.duplicate) {
    return "That file was already imported. Nothing changed.";
  }

  const { recorded, alreadyKnown, collapsed } = imported.observations;
  const { opened, reopened, fixed } = imported.findings;
  const observations =
    recorded === 0
      ? "No new observations"
      : `${recorded} new observation${recorded === 1 ? "" : "s"}`;
  const extras = [
    alreadyKnown > 0 ? `${alreadyKnown} already known` : null,
    collapsed > 0 ? `${collapsed} duplicate${collapsed === 1 ? "" : "s"} collapsed` : null,
  ].filter(Boolean);
  const findings = [
    opened > 0 ? `${opened} opened` : null,
    reopened > 0 ? `${reopened} reopened` : null,
    fixed > 0 ? `${fixed} fixed` : null,
  ].filter(Boolean);

  return [
    `${observations}${extras.length > 0 ? ` (${extras.join(", ")})` : ""}.`,
    findings.length > 0 ? `Findings: ${findings.join(", ")}.` : "No finding changed.",
  ].join(" ");
}
