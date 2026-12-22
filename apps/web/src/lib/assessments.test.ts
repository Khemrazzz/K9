import { describe, expect, it } from "vitest";
import {
  describeImportProblem,
  formatBytes,
  formatProblem,
  hasJsonExtension,
  importSuccessMessage,
  MAX_IMPORT_BYTES,
  severityTone,
} from "./assessments";

describe("import problems", () => {
  it("turns API codes into plain language", () => {
    expect(describeImportProblem("unsupported_prowler_version")).toContain("Prowler 5.44.0");
    expect(describeImportProblem("unknown_code")).toBe("The file was rejected.");
  });

  it("names the finding, field and resource without echoing content", () => {
    const line = formatProblem({
      code: "invalid_field",
      index: 2,
      field: "cloud.account.uid",
      checkId: "s3_bucket_level_public_access_block",
      resourceUid: "arn:aws:s3:::k9-logs",
      location: "eu-west-1",
    });
    expect(line).toBe("Finding 3: A field has an invalid value. (cloud.account.uid) — arn:aws:s3:::k9-logs");
  });

  it("does not invent a position when the API has none", () => {
    expect(
      formatProblem({ code: "malformed_json", index: null, field: null, checkId: null, resourceUid: null, location: null }),
    ).toBe("The file is not valid JSON.");
  });
});

describe("upload limits", () => {
  it("formats the limit for the interface", () => {
    expect(formatBytes(MAX_IMPORT_BYTES)).toBe("64 MB");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(12)).toBe("12 bytes");
  });

  it("only treats .json names as importable", () => {
    expect(hasJsonExtension("scan.ocsf.json")).toBe(true);
    expect(hasJsonExtension("SCAN.JSON")).toBe(true);
    expect(hasJsonExtension("scan.json.exe")).toBe(false);
    expect(hasJsonExtension("scan")).toBe(false);
  });
});

describe("severity", () => {
  it("maps severity to the console's three tones", () => {
    expect(severityTone("Critical")).toBe("danger");
    expect(severityTone("High")).toBe("danger");
    expect(severityTone("Medium")).toBe("warn");
    expect(severityTone("Low")).toBe("neutral");
    expect(severityTone("")).toBe("neutral");
  });
});

describe("import summary", () => {
  const base = {
    duplicate: false,
    observations: { received: 10, recorded: 10, alreadyKnown: 0, collapsed: 0 },
    findings: { opened: 6, reopened: 0, fixed: 0 },
  };

  it("reports what the import changed", () => {
    expect(importSuccessMessage(base)).toBe("10 new observations. Findings: 6 opened.");
  });

  it("reports a re-export without inventing changes", () => {
    expect(
      importSuccessMessage({
        duplicate: false,
        observations: { received: 9, recorded: 0, alreadyKnown: 9, collapsed: 0 },
        findings: { opened: 0, reopened: 0, fixed: 0 },
      }),
    ).toBe("No new observations (9 already known). No finding changed.");
  });

  it("distinguishes an exact duplicate upload", () => {
    expect(importSuccessMessage({ ...base, duplicate: true })).toBe("That file was already imported. Nothing changed.");
  });

  it("mentions collapsed duplicates and every state transition", () => {
    expect(
      importSuccessMessage({
        duplicate: false,
        observations: { received: 2, recorded: 1, alreadyKnown: 0, collapsed: 1 },
        findings: { opened: 1, reopened: 2, fixed: 3 },
      }),
    ).toBe("1 new observation (1 duplicate collapsed). Findings: 1 opened, 2 reopened, 3 fixed.");
  });
});
