/**
 * Backend plugin entrypoint.
 *
 * Responsibilities:
 *  1. Passively inspect proxied request/response pairs, run the detector, and
 *     raise Caido Findings for PHP->shell candidates.
 *  2. Expose an RPC API the frontend calls to (a) list findings and
 *     (b) generate a PoC payload for a confirmed, authorized finding.
 */

import type { DefineAPI, SDK } from "@caido/sdk-backend";
import { analyze, type Candidate, type RequestView, type ResponseView } from "./detector";
import { generatePayload, type GenerateOptions, type GeneratedPayload } from "./payloads";

// Keep a rolling in-memory list so the UI can show what was found this session.
const recent: Array<Candidate & { url: string; method: string }> = [];
const MAX_RECENT = 500;

function toRequestView(request: any): RequestView {
  const query: Record<string, string> = {};
  const url = request.getUrl?.() ?? request.getPath?.() ?? "";
  try {
    const u = new URL(url);
    u.searchParams.forEach((v, k) => (query[k] = v));
  } catch {
    /* relative URL — skip query parsing */
  }
  const headers: Record<string, string> = {};
  const rawHeaders = request.getHeaders?.() ?? {};
  for (const [k, v] of Object.entries(rawHeaders)) {
    headers[k.toLowerCase()] = Array.isArray(v) ? (v as string[]).join(", ") : String(v);
  }
  const rawBody = request.getBody?.()?.toText?.() ?? "";
  const bodyParams: Record<string, string> = {};
  if ((headers["content-type"] || "").includes("application/x-www-form-urlencoded")) {
    for (const pair of rawBody.split("&")) {
      const [k, v = ""] = pair.split("=");
      if (k) bodyParams[decodeURIComponent(k)] = decodeURIComponent(v);
    }
  }
  return {
    method: request.getMethod?.() ?? "GET",
    url,
    path: request.getPath?.() ?? url,
    query,
    bodyParams,
    headers,
    rawBody,
  };
}

function toResponseView(response: any): ResponseView {
  const headers: Record<string, string> = {};
  const rawHeaders = response.getHeaders?.() ?? {};
  for (const [k, v] of Object.entries(rawHeaders)) {
    headers[k.toLowerCase()] = Array.isArray(v) ? (v as string[]).join(", ") : String(v);
  }
  return {
    status: response.getCode?.() ?? 0,
    headers,
    body: response.getBody?.()?.toText?.() ?? "",
  };
}

/** Called for each intercepted response. */
async function onResponse(sdk: SDK, request: any, response: any): Promise<void> {
  let candidates: Candidate[];
  try {
    candidates = analyze(toRequestView(request), toResponseView(response));
  } catch (e) {
    sdk.console.error(`php2shell analyze error: ${String(e)}`);
    return;
  }
  if (candidates.length === 0) return;

  const url = request.getUrl?.() ?? request.getPath?.() ?? "";
  const method = request.getMethod?.() ?? "GET";

  for (const c of candidates) {
    recent.unshift({ ...c, url, method });
    if (recent.length > MAX_RECENT) recent.pop();

    try {
      await sdk.findings.create({
        title: `[PHP2Shell] ${c.title}`,
        description:
          `Category: ${c.category}\n` +
          `Severity: ${c.severity}  (confidence ${(c.confidence * 100).toFixed(0)}%)\n` +
          (c.parameter ? `Suspect parameter: ${c.parameter}\n` : "") +
          `Evidence: ${c.evidence}\n\n` +
          `Remediation: ${c.remediation}\n\n` +
          `Confirm with the PHP2Shell panel (benign nonce payload first).`,
        reporter: "PHP2Shell",
        request,
        // dedupe so the same URL+title isn't raised on every repeat
        dedupeKey: `php2shell:${method}:${new URL(url, "http://x").pathname}:${c.title}`,
      });
    } catch (e) {
      sdk.console.error(`php2shell finding error: ${String(e)}`);
    }
  }
}

// ── RPC surface exposed to the frontend ───────────────────────────────────

function listFindings(): Array<Candidate & { url: string; method: string }> {
  return recent;
}

function makePayload(_sdk: SDK, opts: GenerateOptions): GeneratedPayload {
  return generatePayload(opts);
}

export type API = DefineAPI<{
  listFindings: typeof listFindings;
  makePayload: typeof makePayload;
}>;

export function init(sdk: SDK<API>): void {
  sdk.api.register("listFindings", listFindings);
  sdk.api.register("makePayload", makePayload);

  // Caido delivers intercepted traffic via the events API.
  sdk.events.onInterceptResponse(async (s, request, response) => {
    await onResponse(s as unknown as SDK, request, response);
  });

  sdk.console.log("PHP2Shell backend initialized — passive scanning active.");
}
