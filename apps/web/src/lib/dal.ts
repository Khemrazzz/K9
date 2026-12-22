import "server-only";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import type { ImportProblem } from "./assessments";
import { getConfig } from "./config";
import { isUsable, type Session } from "./session";
import { readSession } from "./session-cookies";

// Data access layer. Every read of the session and every API call goes through here.
// The API decides what the user may see; this layer only attaches their token and turns
// responses into results the UI can render.

export async function requireSession(): Promise<Session> {
  const session = await readSession(await cookies(), getConfig());
  if (!session) {
    redirect("/auth/login");
  }
  if (!isUsable(session)) {
    // The proxy refreshes before expiry; reaching this means refresh was not possible.
    redirect("/auth/login?reason=expired");
  }
  return session;
}

export type ApiFailure = (
  | { ok: false; kind: "forbidden" | "not-found" | "conflict" | "invalid"; detail?: string }
  | { ok: false; kind: "unavailable" }
) & {
  /** Structured rejections from the assessment import API. Never finding content. */
  problems?: ImportProblem[];
  truncated?: boolean;
};

export type ApiResult<T> = { ok: true; data: T } | ApiFailure;

export type ApiRequest = {
  method?: "GET" | "POST";
  /** JSON request body. */
  body?: unknown;
  /** Raw request body, for file uploads. */
  raw?: { data: ArrayBuffer; contentType: string };
};

const TIMEOUT_MS = 10_000;

export async function callApi<T>(path: string, init: ApiRequest = {}): Promise<ApiResult<T>> {
  const session = await requireSession();
  const config = getConfig();
  const contentType = init.raw?.contentType ?? (init.body === undefined ? undefined : "application/json");

  let response: Response;
  try {
    response = await fetch(new URL(path, config.apiUrl), {
      method: init.method ?? "GET",
      headers: {
        Authorization: `Bearer ${session.accessToken}`,
        Accept: "application/json",
        ...(contentType === undefined ? {} : { "Content-Type": contentType }),
      },
      body: init.raw ? init.raw.data : init.body === undefined ? undefined : JSON.stringify(init.body),
      cache: "no-store",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (error) {
    console.error(`K9 API unreachable: ${init.method ?? "GET"} ${path}: ${(error as Error).name}`);
    return { ok: false, kind: "unavailable" };
  }

  if (response.ok) {
    return { ok: true, data: (await response.json()) as T };
  }
  if (response.status === 401) {
    redirect("/auth/login?reason=expired");
  }

  const info = await problemInfo(response);
  switch (response.status) {
    case 400:
      return { ok: false, kind: "invalid", detail: info.detail, problems: info.problems, truncated: info.truncated };
    case 403:
      return { ok: false, kind: "forbidden", detail: info.detail };
    case 404:
      return { ok: false, kind: "not-found", detail: info.detail };
    case 409:
      return { ok: false, kind: "conflict", detail: info.detail, problems: info.problems, truncated: info.truncated };
    case 413:
      return { ok: false, kind: "invalid", detail: "The file is larger than the import limit." };
    case 415:
      return { ok: false, kind: "invalid", detail: "Upload the file as JSON." };
    default:
      console.error(`K9 API error: ${init.method ?? "GET"} ${path} returned ${response.status}`);
      return { ok: false, kind: "unavailable" };
  }
}

type ProblemInfo = { detail?: string; problems?: ImportProblem[]; truncated?: boolean };

async function problemInfo(response: Response): Promise<ProblemInfo> {
  try {
    const body = (await response.json()) as { detail?: unknown; problems?: unknown; truncated?: unknown };
    return {
      detail: typeof body.detail === "string" ? body.detail : undefined,
      problems: Array.isArray(body.problems) ? body.problems.filter(isImportProblem) : undefined,
      truncated: body.truncated === true,
    };
  } catch {
    return {};
  }
}

function isImportProblem(value: unknown): value is ImportProblem {
  if (typeof value !== "object" || value === null || !("code" in value)) {
    return false;
  }
  const problem = value as Record<string, unknown>;
  return (
    typeof problem.code === "string" &&
    (problem.index === null || typeof problem.index === "number") &&
    (problem.field === null || typeof problem.field === "string") &&
    (problem.checkId === null || typeof problem.checkId === "string") &&
    (problem.resourceUid === null || typeof problem.resourceUid === "string") &&
    (problem.location === null || typeof problem.location === "string")
  );
}
