"use client";

import { useActionState, useEffect, useRef } from "react";
import { formatBytes, formatProblem, MAX_IMPORT_BYTES } from "@/lib/assessments";
import { importProwler, type ImportState } from "../../../actions";

export function ImportForm({ organizationId }: { organizationId: string }) {
  const [state, action, pending] = useActionState<ImportState, FormData>(
    importProwler.bind(null, organizationId),
    {},
  );
  const formRef = useRef<HTMLFormElement>(null);

  // A successful import clears the file input so the same scan is not uploaded twice by
  // accident. The result stays visible in the status message.
  useEffect(() => {
    if (state.success) {
      formRef.current?.reset();
    }
  }, [state.success]);

  return (
    <form action={action} ref={formRef}>
      <div className="field">
        <label htmlFor="import-file">Prowler OCSF file</label>
        <input
          id="import-file"
          name="file"
          type="file"
          accept=".json,application/json"
          required
          aria-describedby="import-help"
        />
        <p id="import-help" className="muted small">
          JSON, up to {formatBytes(MAX_IMPORT_BYTES)}. Nothing is written unless the whole file is valid.
        </p>
      </div>
      <button className="button primary" type="submit" disabled={pending}>
        {pending ? "Importing…" : "Import scan"}
      </button>

      {state.error && (
        <p className="alert error" role="alert">
          {state.error}
        </p>
      )}
      {state.problems && state.problems.length > 0 && (
        <div className="alert error" role="alert">
          <p>Nothing was imported. Fix these and try again:</p>
          <ul className="problems">
            {state.problems.map((problem, index) => (
              <li key={`${problem.code}-${problem.index ?? "file"}-${index}`}>{formatProblem(problem)}</li>
            ))}
          </ul>
          {state.truncated && <p>The report was truncated; more problems may remain.</p>}
        </div>
      )}
      {state.success && (
        <p className="alert success" role="status">
          {state.success}
        </p>
      )}
    </form>
  );
}
