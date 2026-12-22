"use server";

import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { revalidatePath } from "next/cache";
import {
  formatBytes,
  hasJsonExtension,
  importSuccessMessage,
  MAX_IMPORT_BYTES,
  type ImportProblem,
} from "@/lib/assessments";
import { getConfig } from "@/lib/config";
import type { ApiFailure } from "@/lib/dal";
import * as k9 from "@/lib/k9-api";
import { isUuid } from "@/lib/request-guards";
import { cookieNames, cookieOptions } from "@/lib/session";

// Server Actions. Each one goes through the data access layer, which re-reads the session;
// the API then authorizes the call. Next.js rejects Server Action calls whose Origin does
// not match the host (CSRF).

export type FormState = { error?: string; success?: string };

/** The import form also shows the bounded, structured rejection report. */
export type ImportState = FormState & { problems?: ImportProblem[]; truncated?: boolean };

const ORGANIZATION_COOKIE_TTL = 60 * 60 * 24 * 30;

export async function selectOrganization(formData: FormData): Promise<void> {
  const organizationId = String(formData.get("organizationId") ?? "");
  const me = await k9.getMe();
  // Only remember organizations the API lists for this user. The cookie is a preference,
  // not a permission: every page load is authorized by the API.
  if (!me.ok || !me.data.organizations.some((o) => o.id === organizationId)) {
    redirect("/app");
  }
  await rememberOrganization(organizationId);
  redirect(`/app/org/${organizationId}`);
}

export async function createOrganization(_: FormState, formData: FormData): Promise<FormState> {
  const name = String(formData.get("name") ?? "").trim();
  if (name.length === 0 || name.length > 200) {
    return { error: "Enter a name of up to 200 characters." };
  }

  const result = await k9.createOrganization(name);
  if (!result.ok) {
    return { error: describeFailure(result) };
  }
  await rememberOrganization(result.data.id);
  redirect(`/app/org/${result.data.id}`);
}

export async function addMember(organizationId: string, _: FormState, formData: FormData): Promise<FormState> {
  if (!isUuid(organizationId)) {
    return { error: "Unknown organization." };
  }
  const email = String(formData.get("email") ?? "").trim();
  const role = String(formData.get("role") ?? "");
  if (!email || !(k9.ROLES as readonly string[]).includes(role)) {
    return { error: "Enter an email address and choose a role." };
  }

  const result = await k9.addMember(organizationId, email, role as k9.Role);
  if (!result.ok) {
    return { error: describeFailure(result) };
  }
  revalidatePath(`/app/org/${organizationId}`);
  return { success: `${email} was added as ${role}.` };
}

export async function importProwler(
  organizationId: string,
  _: ImportState,
  formData: FormData,
): Promise<ImportState> {
  if (!isUuid(organizationId)) {
    return { error: "Unknown organization." };
  }

  // The API authenticates and re-authorizes this call with the user's own token, and
  // validates the file's content. These checks only shape an early, readable message.
  const file = formData.get("file");
  if (!(file instanceof File) || file.size === 0) {
    return { error: "Choose a Prowler OCSF JSON file." };
  }
  if (!hasJsonExtension(file.name)) {
    return { error: "Choose a .json file exported by Prowler." };
  }
  if (file.size > MAX_IMPORT_BYTES) {
    return { error: `The file is larger than ${formatBytes(MAX_IMPORT_BYTES)}.` };
  }

  let buffer: ArrayBuffer;
  try {
    buffer = await file.arrayBuffer();
  } catch (error) {
    console.error(`Could not read an uploaded scan: ${(error as Error).name}`);
    return { error: "The file could not be read. Choose it again." };
  }
  if (buffer.byteLength === 0) {
    return { error: "Choose a non-empty Prowler OCSF JSON file." };
  }
  if (buffer.byteLength > MAX_IMPORT_BYTES) {
    return { error: `The file is larger than ${formatBytes(MAX_IMPORT_BYTES)}.` };
  }

  const result = await k9.importProwler(organizationId, buffer);
  if (!result.ok) {
    return {
      error: describeImportFailure(result),
      problems: result.problems,
      truncated: result.truncated,
    };
  }

  revalidatePath(`/app/org/${organizationId}/imports`);
  revalidatePath(`/app/org/${organizationId}/findings`);
  revalidatePath(`/app/org/${organizationId}`);
  return { success: importSuccessMessage(result.data) };
}

function describeImportFailure(failure: ApiFailure): string {
  switch (failure.kind) {
    case "conflict":
      return "This scan contradicts evidence K9 already stored. Nothing was imported.";
    case "forbidden":
      return "You need the Analyst role to import scans.";
    case "invalid":
      return failure.detail ?? "The file was rejected.";
    case "not-found":
      return "That organization no longer exists.";
    case "unavailable":
      return "K9 is temporarily unavailable. Nothing was imported.";
  }
}

async function rememberOrganization(organizationId: string) {
  const config = getConfig();
  (await cookies()).set(
    cookieNames(config.secureCookies).organization,
    organizationId,
    cookieOptions(config.secureCookies, ORGANIZATION_COOKIE_TTL),
  );
}

function describeFailure(failure: ApiFailure): string {
  switch (failure.kind) {
    case "forbidden":
      return failure.detail ?? "You do not have permission to do that.";
    case "not-found":
      return failure.detail ?? "Not found.";
    case "conflict":
      return failure.detail ?? "That already exists.";
    case "invalid":
      return failure.detail ?? "The request was not valid.";
    case "unavailable":
      return "K9 is temporarily unavailable. Please try again.";
  }
}
