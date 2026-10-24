/**
 * Frontend plugin entrypoint — adds a "PHP2Shell" page to Caido's sidebar.
 *
 * Two panels:
 *   • Findings  — live list of candidates raised by the backend scanner.
 *   • Generate  — build a PoC payload for a confirmed, authorized finding.
 */

import type { Caido } from "@caido/sdk-frontend";
import type { API } from "../../backend/src/index";

type FrontendSDK = Caido<API>;

const CATEGORIES = ["lfi", "rfi", "upload", "deserialization", "eval-sink", "command-sink"] as const;
const MODES = ["nonce", "sysinfo", "command"] as const;

function el(tag: string, attrs: Record<string, string> = {}, text?: string): HTMLElement {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text !== undefined) e.textContent = text;
  return e;
}

function buildFindingsPanel(sdk: FrontendSDK): HTMLElement {
  const wrap = el("div", { class: "p2s-panel" });
  wrap.appendChild(el("h2", {}, "Findings"));
  const refresh = el("button", { class: "p2s-btn" }, "Refresh") as HTMLButtonElement;
  const list = el("div", { class: "p2s-list" });
  wrap.appendChild(refresh);
  wrap.appendChild(list);

  const render = async () => {
    list.innerHTML = "";
    const findings = await sdk.backend.listFindings();
    if (!findings.length) {
      list.appendChild(el("p", { class: "p2s-empty" }, "No candidates yet — proxy some PHP traffic."));
      return;
    }
    for (const f of findings) {
      const row = el("div", { class: `p2s-finding sev-${f.severity}` });
      row.appendChild(el("span", { class: "p2s-sev" }, f.severity.toUpperCase()));
      row.appendChild(el("span", { class: "p2s-title" }, f.title));
      row.appendChild(el("div", { class: "p2s-meta" },
        `${f.method} ${f.url}` + (f.parameter ? `  ·  param: ${f.parameter}` : "")));
      row.appendChild(el("code", { class: "p2s-ev" }, f.evidence));
      list.appendChild(row);
    }
  };

  refresh.addEventListener("click", render);
  void render();
  return wrap;
}

function buildGeneratePanel(sdk: FrontendSDK): HTMLElement {
  const wrap = el("div", { class: "p2s-panel" });
  wrap.appendChild(el("h2", {}, "Generate PoC Payload"));
  wrap.appendChild(el("p", { class: "p2s-warn" },
    "Authorized testing only. Start with the benign 'nonce' mode to confirm execution before anything else."));

  const category = el("select", { class: "p2s-input" }) as HTMLSelectElement;
  CATEGORIES.forEach((c) => category.appendChild(el("option", { value: c }, c)));

  const mode = el("select", { class: "p2s-input" }) as HTMLSelectElement;
  MODES.forEach((m) => mode.appendChild(el("option", { value: m }, m)));

  const param = el("input", { class: "p2s-input", placeholder: "parameter name (e.g. file, page)" }) as HTMLInputElement;
  const command = el("input", { class: "p2s-input", placeholder: "command (command mode only, default: id)" }) as HTMLInputElement;

  const authLabel = el("label", { class: "p2s-check" });
  const auth = el("input", { type: "checkbox" }) as HTMLInputElement;
  authLabel.appendChild(auth);
  authLabel.appendChild(el("span", {}, " I am authorized to test this target"));

  const go = el("button", { class: "p2s-btn" }, "Generate") as HTMLButtonElement;
  const out = el("pre", { class: "p2s-out" });

  const field = (label: string, control: HTMLElement) => {
    const f = el("div", { class: "p2s-field" });
    f.appendChild(el("label", {}, label));
    f.appendChild(control);
    return f;
  };

  wrap.appendChild(field("Sink category", category));
  wrap.appendChild(field("Mode", mode));
  wrap.appendChild(field("Parameter", param));
  wrap.appendChild(field("Command", command));
  wrap.appendChild(authLabel);
  wrap.appendChild(go);
  wrap.appendChild(out);

  go.addEventListener("click", async () => {
    out.textContent = "Generating…";
    const res = await sdk.backend.makePayload({
      category: category.value as any,
      mode: mode.value as any,
      authorized: auth.checked,
      parameter: param.value || undefined,
      command: command.value || undefined,
    });
    if (!res.payload && res.warnings.length) {
      out.textContent = "⚠ " + res.warnings.join("\n");
      return;
    }
    out.textContent =
      `# nonce: ${res.nonce}\n\n` +
      `## payload\n${res.payload}\n\n` +
      `## delivery\n${res.delivery}\n\n` +
      `## success signal\n${res.successSignal}\n\n` +
      `## variants\n${res.variants.map((v) => "- " + v).join("\n")}\n\n` +
      (res.warnings.length ? `## warnings\n${res.warnings.map((w) => "⚠ " + w).join("\n")}\n` : "");
  });

  return wrap;
}

export function init(sdk: FrontendSDK): void {
  const root = el("div", { class: "p2s-root" });
  root.appendChild(buildFindingsPanel(sdk));
  root.appendChild(buildGeneratePanel(sdk));

  sdk.navigation.addPage("/php2shell", { body: root });
  sdk.sidebar.registerItem("PHP2Shell", "/php2shell", { icon: "fas fa-bug" });
}
