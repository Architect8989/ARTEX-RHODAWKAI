import { t } from "@/i18n";
import { clearSession } from "@/lib/auth";

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("artex_token");
}

// ApiError is what http() throws for a non-2xx response: the message is the
// server's {error} (or "METHOD path: status"), and status lets callers tell
// failures apart. code carries the server's machine-readable {code}
// discriminator when the body has one (e.g. "SCOPE_REQUIRED",
// "SCOPE_COMPILER_TAMPERED"), so UI can react to the failure class instead of
// parsing message text.
export class ApiError extends Error {
  status: number;
  code?: string;
  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    if (code) this.code = code;
  }
}

// ForbiddenError is thrown for a 403: the session is valid but may not do this.
// It is an ApiError with status 403, so existing status checks keep working,
// and its message is ready to show in a toast.
export class ForbiddenError extends ApiError {
  constructor(message: string) {
    super(message, 403);
    this.name = "ForbiddenError";
  }
}

// errorInfo parses one structured error body: message is the server's {error}
// text (or the fallback for an empty or non-JSON response), code is the
// optional machine-readable {code} field (scope authority and compiler
// endpoints attach it to 422/502/503 bodies).
export async function errorInfo(r: Response, fallback: string): Promise<{ message: string; code?: string }> {
  try {
    const payload = (await r.json()) as { error?: unknown; code?: unknown };
    let message = fallback;
    if (typeof payload.error === "string" && payload.error.trim()) message = payload.error.trim();
    const code = typeof payload.code === "string" && payload.code.trim() ? payload.code.trim() : undefined;
    return code ? { message, code } : { message };
  } catch {
    // Keep the fallback.
    return { message: fallback };
  }
}

// errorMessage returns the server's {error} text, or fallback for an empty or
// non-JSON error response.
export async function errorMessage(r: Response, fallback: string): Promise<string> {
  return (await errorInfo(r, fallback)).message;
}

// apiFetch sends a request to /api<path> with the session token. Every API
// call goes through it, so a 401 and a 403 are handled in one place:
//   - 401: clear the rejected session if it's still current and throw.
//     /auth/login is the exception: its 401 means bad
//     credentials, so the caller gets the server message and the session stays.
//   - 403: throws ForbiddenError with the server's message.
// Any other response is returned for the caller to read.
export async function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  const token = getToken();
  const r = await fetch(`/api${path}`, {
    ...init,
    credentials: "same-origin",
    redirect: "error",
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (r.status === 401) {
    // /auth/login answers 401 for bad credentials; every other 401 is an
    // expired session. A wrong current password on change-password is a 403.
    if (path === "/auth/login") {
      throw new ApiError(await errorMessage(r, t("Unauthorized")), 401);
    }
    // Another tab may have signed in while this request was in flight.
    if (getToken() === token) clearSession();
    throw new ApiError(t("Unauthorized"), r.status);
  }
  if (r.status === 403) {
    throw new ForbiddenError(await errorMessage(r, `${init?.method ?? "GET"} ${path}: ${r.status}`));
  }
  return r;
}

// signOut revokes the server session (POST /api/auth/logout), then drops the
// token and the route-guard cookie and goes to /login. A failed or slow logout
// (given up after SIGN_OUT_TIMEOUT_MS) still signs out here: the token leaves
// this browser either way.
const SIGN_OUT_TIMEOUT_MS = 5000;

export async function signOut(): Promise<void> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), SIGN_OUT_TIMEOUT_MS);
  try {
    await apiFetch("/auth/logout", { method: "POST", signal: ctl.signal });
  } catch {
    // Ignored, see above.
  } finally {
    clearTimeout(timer);
  }
  clearSession();
}
