/**
 * detector.ts — signature engine for PHP "path-to-shell" conditions.
 *
 * Each signature looks for an *indicator* that a request/response pair exposes a
 * sink an attacker could escalate to code execution: local/remote file include,
 * arbitrary file upload, unsafe deserialization, or direct command/eval sinks.
 *
 * The engine is intentionally conservative and reports *candidates* with a
 * confidence score. Nothing here exploits anything — it only classifies traffic.
 * Confirmation is a deliberate, human-triggered step (see verifier.ts).
 */

export type Severity = "info" | "low" | "medium" | "high";

export interface Candidate {
  id: string;
  title: string;
  severity: Severity;
  confidence: number; // 0..1
  category:
    | "lfi"
    | "rfi"
    | "upload"
    | "deserialization"
    | "eval-sink"
    | "command-sink"
    | "error-disclosure";
  evidence: string; // short human-readable snippet that triggered the match
  parameter?: string; // the parameter most likely to be the injection point
  remediation: string;
}

export interface RequestView {
  method: string;
  url: string; // full URL
  path: string;
  query: Record<string, string>;
  bodyParams: Record<string, string>;
  headers: Record<string, string>;
  rawBody: string;
}

export interface ResponseView {
  status: number;
  headers: Record<string, string>;
  body: string;
}

/** Parameter names that commonly feed file-inclusion / command sinks in PHP apps. */
const SUSPECT_PARAMS = [
  "file", "page", "path", "include", "inc", "template", "tpl", "lang",
  "view", "load", "doc", "document", "folder", "dir", "root", "pg",
  "cmd", "command", "exec", "system", "func", "function", "callback", "call",
  "data", "input", "arg", "code", "eval", "php", "action", "do",
];

/** Response fragments that reveal the app is PHP and/or hit a dangerous sink. */
const PHP_ERROR_SIGNS = [
  /Fatal error:.*?(eval|assert|create_function|preg_replace)/i,
  /Warning:\s*(include|include_once|require|require_once|fopen|file_get_contents)\(/i,
  /Warning:\s*(system|exec|shell_exec|passthru|proc_open|popen)\(/i,
  /Warning:\s*unserialize\(/i,
  /Uncaught\s+(Error|TypeError).*?\bphar:\/\//i,
  /allow_url_include/i,
  /failed to open stream/i,
  /called in .*?\.php on line \d+/i,
];

/** Content that indicates an LFI actually dereferenced a sensitive file. */
const LFI_PROOF = [
  /root:.*?:0:0:/, // /etc/passwd
  /\[(extensions|mysqld|boot loader)\]/i, // win.ini / my.ini style
  /DB_PASSWORD|DB_HOST|define\(\s*['"]DB_/i, // leaked wp-config etc.
  /<\?php/, // raw PHP source returned (php://filter read)
];

const UPLOAD_HINTS = [
  /enctype\s*=\s*["']multipart\/form-data["']/i,
  /<input[^>]+type\s*=\s*["']file["']/i,
];

function headerHasPhp(resp: ResponseView): boolean {
  const server = (resp.headers["server"] || "").toLowerCase();
  const powered = (resp.headers["x-powered-by"] || "").toLowerCase();
  const ct = (resp.headers["content-type"] || "").toLowerCase();
  const cookies = (resp.headers["set-cookie"] || "").toLowerCase();
  return (
    powered.includes("php") ||
    server.includes("php") ||
    cookies.includes("phpsessid") ||
    ct.includes("application/x-httpd-php")
  );
}

function pickSuspectParam(req: RequestView): string | undefined {
  const all = { ...req.query, ...req.bodyParams };
  for (const name of Object.keys(all)) {
    if (SUSPECT_PARAMS.includes(name.toLowerCase())) return name;
  }
  // Heuristic: any param whose value looks like a path or ends in .php
  for (const [name, value] of Object.entries(all)) {
    if (/(\.php\b|\/|\.\.|^[a-z0-9_\-]+\.(inc|tpl|html?)$)/i.test(value)) return name;
  }
  return undefined;
}

let counter = 0;
function nextId(prefix: string): string {
  counter += 1;
  return `${prefix}-${Date.now().toString(36)}-${counter}`;
}

/**
 * Analyze one request/response pair and return zero or more candidates.
 */
export function analyze(req: RequestView, resp: ResponseView): Candidate[] {
  const out: Candidate[] = [];
  const isPhp = headerHasPhp(resp) || /\.php(\?|$)/i.test(req.path);
  const suspect = pickSuspectParam(req);

  // 1. PHP error disclosure pointing at a dangerous function.
  for (const re of PHP_ERROR_SIGNS) {
    const m = resp.body.match(re);
    if (m) {
      out.push({
        id: nextId("err"),
        title: "PHP error discloses a code/file sink",
        severity: "medium",
        confidence: 0.55,
        category: "error-disclosure",
        evidence: m[0].slice(0, 180),
        parameter: suspect,
        remediation:
          "Disable display_errors in production; validate/whitelist inputs reaching include/eval/command functions.",
      });
      break;
    }
  }

  // 2. Local file inclusion — proof of a dereferenced sensitive file.
  for (const re of LFI_PROOF) {
    if (re.test(resp.body)) {
      out.push({
        id: nextId("lfi"),
        title: "Local File Inclusion / arbitrary file read",
        severity: "high",
        confidence: 0.85,
        category: "lfi",
        evidence: (resp.body.match(re)?.[0] || "").slice(0, 120),
        parameter: suspect,
        remediation:
          "Never pass user input to include/require/fopen. Use a fixed whitelist map of allowed files.",
      });
      break;
    }
  }

  // 3. LFI/RFI candidate from the request shape alone (traversal / wrappers / URLs).
  const allParams = { ...req.query, ...req.bodyParams };
  for (const [name, value] of Object.entries(allParams)) {
    if (/(^|[?&=])php:\/\/|data:\/\/|expect:\/\/|phar:\/\//i.test(value)) {
      out.push({
        id: nextId("wrap"),
        title: "PHP stream wrapper supplied in parameter",
        severity: "high",
        confidence: 0.7,
        category: value.toLowerCase().includes("phar") ? "deserialization" : "lfi",
        evidence: `${name}=${value.slice(0, 80)}`,
        parameter: name,
        remediation:
          "Reject php://, data://, expect://, phar:// wrappers; set allow_url_include=Off.",
      });
    } else if (/\.\.(%2f|\/|\\)/i.test(value) && isPhp) {
      out.push({
        id: nextId("trav"),
        title: "Path traversal sequence in a PHP parameter",
        severity: "medium",
        confidence: 0.5,
        category: "lfi",
        evidence: `${name}=${value.slice(0, 80)}`,
        parameter: name,
        remediation: "Canonicalize and whitelist paths; reject '..' segments.",
      });
    } else if (/^https?:\/\//i.test(value) && SUSPECT_PARAMS.includes(name.toLowerCase())) {
      out.push({
        id: nextId("rfi"),
        title: "Remote URL in an include-like parameter (possible RFI)",
        severity: "high",
        confidence: 0.45,
        category: "rfi",
        evidence: `${name}=${value.slice(0, 80)}`,
        parameter: name,
        remediation: "Set allow_url_include=Off; never include remote URLs.",
      });
    }
  }

  // 4. Arbitrary file upload surface.
  if (isPhp && req.method === "GET") {
    for (const re of UPLOAD_HINTS) {
      if (re.test(resp.body)) {
        out.push({
          id: nextId("upl"),
          title: "File upload form on a PHP app (check extension/MIME filtering)",
          severity: "low",
          confidence: 0.3,
          category: "upload",
          evidence: (resp.body.match(re)?.[0] || "").slice(0, 120),
          remediation:
            "Enforce an extension allowlist, store outside webroot, and disable PHP execution in the upload dir.",
        });
        break;
      }
    }
  }

  // 5. Multipart upload that includes a PHP-executable filename.
  if (req.method === "POST" && /multipart\/form-data/i.test(req.headers["content-type"] || "")) {
    const m = req.rawBody.match(/filename="([^"]+\.(php\d?|phtml|phar|pht|inc))"/i);
    if (m) {
      out.push({
        id: nextId("uplx"),
        title: "Upload of a PHP-executable file extension observed",
        severity: "high",
        confidence: 0.6,
        category: "upload",
        evidence: m[0].slice(0, 120),
        remediation:
          "Reject php/phtml/phar/pht/inc by extension AND content sniff; re-encode images.",
      });
    }
  }

  return out;
}

/** Suspect-parameter list exported for the active verifier/UI. */
export { SUSPECT_PARAMS };
