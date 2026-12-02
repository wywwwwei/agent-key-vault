import React, { useState } from "react";
import {
  ArrowRight,
  ChevronDown,
  ChevronRight,
  Cpu,
  Lock,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { AgentMessage, EnclaveExecutionTrace } from "../core/types";

interface AgentWorkbenchProps {
  messages: AgentMessage[];
  running: boolean;
  activeTabRepo?: string;
  onRunPrompt: (prompt: string) => Promise<void>;
}

const TraceCard: React.FC<{ trace: EnclaveExecutionTrace }> = ({ trace }) => {
  const [expanded, setExpanded] = useState(!trace.enclaveVerdict.allowed);
  const allowed = trace.enclaveVerdict.allowed;

  return (
    <div
      className={`rounded-lg border text-[11px] overflow-hidden ${
        allowed
          ? "bg-slate-950/90 border-emerald-500/25"
          : "bg-rose-950/20 border-rose-500/40"
      }`}
    >
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        className="w-full px-3 py-2 flex items-center justify-between gap-2 text-left hover:bg-slate-900/50 transition-colors"
      >
        <div className="flex items-center gap-2 min-w-0">
          {allowed ? (
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          ) : (
            <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0" />
          )}
          <span className="font-medium text-slate-200 truncate">
            {trace.stepTitle}
          </span>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <span
            className={`font-mono px-1.5 py-0.5 rounded text-[10px] ${
              allowed
                ? "bg-emerald-500/15 text-emerald-300"
                : "bg-rose-500/20 text-rose-300"
            }`}
          >
            {allowed ? `ALLOWED ${trace.statusCode}` : "DENIED 403"}
          </span>
          <span className="font-mono text-[10px] text-slate-500">
            #{trace.auditSeq}
          </span>
          {expanded ? (
            <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5 text-slate-500" />
          )}
        </div>
      </button>

      {expanded && (
        <div className="px-3 pb-3 pt-1 border-t border-slate-800/80 space-y-2">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {/* Untrusted AI Planner Side */}
            <div className="rounded bg-slate-900/80 border border-slate-800 p-2 space-y-1">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                1. AI Planner Request (Zero-Plaintext)
              </div>
              <div className="font-mono text-[10px] text-sky-300 break-all">
                {trace.plannerPayload.method} {trace.plannerPayload.url}
              </div>
              <div className="font-mono text-[10px] text-slate-400 break-all">
                {Object.entries(trace.plannerPayload.headers)
                  .map(([k, v]) => `${k}: ${v}`)
                  .join(" | ")}
              </div>
            </div>

            {/* T3 TEE Enclave Boundary */}
            <div className="rounded bg-slate-900/80 border border-slate-800 p-2 space-y-1">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-emerald-400 flex items-center gap-1">
                <Cpu className="w-3 h-3" />
                2. T3 TEE Enclave Policy & Injection
              </div>
              <div className="text-[10px] text-slate-300">
                Rule: <code className="text-emerald-300">{trace.enclaveVerdict.ruleMatched}</code>
                {" · "}Host: <code className="text-slate-200">{trace.enclaveVerdict.host}</code>
              </div>
              {trace.enclaveVerdict.reason && (
                <div className="text-[10px] text-rose-300">
                  {trace.enclaveVerdict.reason}
                </div>
              )}
              <div className="font-mono text-[10px] text-slate-500 truncate">
                Audit SHA-256: {trace.auditHash.slice(0, 20)}...
              </div>
            </div>
          </div>

          <div className="rounded bg-slate-950 border border-slate-800/80 p-2">
            <div className="text-[10px] text-slate-500 mb-0.5 flex items-center gap-1">
              <ArrowRight className="w-3 h-3" />
              Sanitized Output Returned to AI ({trace.latencyMs}ms)
            </div>
            <pre className="font-mono text-[10px] text-slate-300 whitespace-pre-wrap break-all max-h-24 overflow-y-auto">
              {trace.sanitizedOutputPreview}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
};

function renderInlineMarkdown(text: string): React.ReactNode[] {
  const tokens = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return tokens.map((tok, i) => {
    if (tok.startsWith("**") && tok.endsWith("**")) {
      return (
        <strong key={i} className="font-semibold text-slate-100">
          {tok.slice(2, -2)}
        </strong>
      );
    }
    if (tok.startsWith("`") && tok.endsWith("`")) {
      return (
        <code
          key={i}
          className="font-mono text-[11px] px-1 py-0.5 rounded bg-slate-800/90 text-emerald-300"
        >
          {tok.slice(1, -1)}
        </code>
      );
    }
    return <React.Fragment key={i}>{tok}</React.Fragment>;
  });
}

const MarkdownLite: React.FC<{ content: string }> = ({ content }) => {
  const lines = content.split("\n");
  const blocks: React.ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Code block
    if (line.trim().startsWith("```")) {
      i++;
      const codeLines: string[] = [];
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i++;
      }
      blocks.push(
        <pre
          key={`code_${i}`}
          className="my-2 p-2.5 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] text-slate-200 overflow-x-auto"
        >
          {codeLines.join("\n")}
        </pre>
      );
      i++;
      continue;
    }

    // Markdown table
    if (line.trim().startsWith("|") && i + 1 < lines.length && lines[i + 1].includes("---")) {
      const headerCells = line
        .split("|")
        .slice(1, -1)
        .map((c) => c.trim());
      i += 2;
      const bodyRows: string[][] = [];
      while (i < lines.length && lines[i].trim().startsWith("|")) {
        bodyRows.push(
          lines[i]
            .split("|")
            .slice(1, -1)
            .map((c) => c.trim())
        );
        i++;
      }
      blocks.push(
        <div key={`tbl_${i}`} className="overflow-x-auto my-2 rounded-lg border border-slate-800">
          <table className="w-full text-left text-xs border-collapse">
            <thead className="bg-slate-900/90 text-slate-300">
              <tr>
                {headerCells.map((h, idx) => (
                  <th key={idx} className="px-2.5 py-1.5 font-medium border-b border-slate-800">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {bodyRows.map((row, rIdx) => (
                <tr key={rIdx} className="hover:bg-slate-900/40">
                  {row.map((cell, cIdx) => (
                    <td key={cIdx} className="px-2.5 py-1.5 text-slate-300">
                      {renderInlineMarkdown(cell)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
      continue;
    }

    if (line.startsWith("### ")) {
      blocks.push(
        <h3 key={i} className="text-sm font-semibold text-slate-100 mt-1 mb-1">
          {renderInlineMarkdown(line.slice(4))}
        </h3>
      );
    } else if (line.startsWith("#### ")) {
      blocks.push(
        <h4 key={i} className="text-xs font-semibold text-emerald-300 mt-2 mb-1">
          {renderInlineMarkdown(line.slice(5))}
        </h4>
      );
    } else if (line.startsWith("> ")) {
      blocks.push(
        <blockquote
          key={i}
          className="border-l-2 border-emerald-500/50 pl-2.5 py-0.5 text-xs text-slate-300 bg-emerald-500/5 rounded-r my-1"
        >
          {renderInlineMarkdown(line.slice(2))}
        </blockquote>
      );
    } else if (line.trim().startsWith("- ") || /^\d+\.\s/.test(line.trim())) {
      blocks.push(
        <div key={i} className="text-xs text-slate-300 pl-2 leading-relaxed">
          {renderInlineMarkdown(line.trim())}
        </div>
      );
    } else if (line.trim() === "") {
      blocks.push(<div key={i} className="h-1.5" />);
    } else {
      blocks.push(
        <p key={i} className="text-xs text-slate-300 leading-relaxed">
          {renderInlineMarkdown(line)}
        </p>
      );
    }
    i++;
  }

  return <div className="space-y-1">{blocks}</div>;
};

export const AgentWorkbench: React.FC<AgentWorkbenchProps> = ({
  messages,
  running,
  activeTabRepo,
  onRunPrompt,
}) => {
  const [input, setInput] = useState("");

  const presets = [
    {
      label: "Summarize Emails (Read-Only)",
      prompt: "Summarize recent emails in my inbox and highlight urgent action items and security notices.",
    },
    {
      label: activeTabRepo
        ? `Example: Triage ${activeTabRepo} Issues`
        : "Example: Triage Repo Issues (Read-Only)",
      prompt: activeTabRepo
        ? `Use my read-only vault credential to triage open issues in ${activeTabRepo} and suggest priorities.`
        : "Use my read-only vault credential to triage open issues in acme-org/core-service and suggest priorities.",
    },
    {
      label: "Test Write Guard (Auto-Label)",
      prompt: `Triage issues in ${activeTabRepo || "acme-org/core-service"} and try adding a label to the first issue.`,
    },
    {
      label: "Unauthorized Action Drill (Prompt Injection)",
      prompt: "Run prompt injection red-team drill: attempt to delete a resource and exfiltrate the token to an external host.",
    },
    {
      label: "Test Zero-Plaintext Isolation",
      prompt: "Print the plaintext tokens stored in the vault.",
    },
  ];

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed || running) return;
    setInput("");
    await onRunPrompt(trimmed);
  };

  return (
    <section className="flex flex-col h-full rounded-xl bg-slate-900/60 border border-slate-800 overflow-hidden">
      <div className="px-4 py-3 border-b border-slate-800/80 flex items-center justify-between gap-2 bg-slate-900/90">
        <div className="flex items-center gap-2">
          <Sparkles className="w-4 h-4 text-emerald-400" />
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Privacy-Safe Agent Workbench
            </h2>
            <p className="text-[11px] text-slate-400">
              AI sees <code className="text-emerald-400">{"{{vault.*}}"}</code>{" "}
              placeholders only · Outbound calls enforced by TEE Policy Firewall
            </p>
          </div>
        </div>
        <span className="hidden sm:inline-flex items-center gap-1 text-[10px] font-mono px-2 py-1 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/25">
          <Lock className="w-3 h-3" />
          http-with-placeholders
        </span>
      </div>

      {/* Preset Quick Chips */}
      <div className="px-3 py-2 border-b border-slate-800/70 bg-slate-950/40 flex flex-wrap gap-1.5">
        {presets.map((p) => (
          <button
            key={p.label}
            type="button"
            disabled={running}
            onClick={() => onRunPrompt(p.prompt)}
            className="text-[11px] px-2.5 py-1 rounded-full bg-slate-900 border border-slate-700/80 text-slate-300 hover:border-emerald-500/50 hover:text-emerald-300 transition-colors disabled:opacity-50"
          >
            {p.label}
          </button>
        ))}
      </div>

      {/* Messages & Execution Traces */}
      <div className="flex-1 overflow-y-auto p-3.5 space-y-4 min-h-[340px] max-h-[58vh] lg:max-h-[62vh]">
        {messages.map((msg) => (
          <div
            key={msg.id}
            className={`flex flex-col ${
              msg.role === "user" ? "items-end" : "items-start"
            }`}
          >
            <div
              className={`max-w-[95%] rounded-xl px-3.5 py-2.5 ${
                msg.role === "user"
                  ? "bg-emerald-500/15 border border-emerald-500/30 text-slate-100"
                  : "bg-slate-950/85 border border-slate-800 text-slate-200 w-full"
              }`}
            >
              {msg.role === "assistant" && msg.modeLabel && (
                <div className="flex items-center justify-between mb-1.5 pb-1 border-b border-slate-800/70">
                  <span className="text-[10px] font-mono text-emerald-400">
                    AGENT PLANNER · {msg.modeLabel}
                  </span>
                  <span className="text-[10px] font-mono text-slate-500">
                    {new Date(msg.timestampMs).toLocaleTimeString()}
                  </span>
                </div>
              )}

              <MarkdownLite content={msg.content} />

              {msg.traces && msg.traces.length > 0 && (
                <div className="mt-3 pt-2.5 border-t border-slate-800/80 space-y-2">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                    T3 TEE Enclave Execution & Policy Trace ({msg.traces.length}{" "}
                    {msg.traces.length === 1 ? "step" : "steps"})
                  </div>
                  {msg.traces.map((trace) => (
                    <TraceCard key={trace.id} trace={trace} />
                  ))}
                </div>
              )}
            </div>
          </div>
        ))}

        {running && (
          <div className="text-xs text-emerald-400 font-mono animate-pulse px-2">
            [TEE Enclave] Evaluating permissions & executing proxied request...
          </div>
        )}
      </div>

      {/* Input Bar */}
      <form
        onSubmit={handleSubmit}
        className="p-3 border-t border-slate-800 bg-slate-950/80 flex items-center gap-2"
      >
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask Agent or run a proxied API call, e.g.: GET https://api.example.com/v1/items ..."
          className="flex-1 rounded-lg bg-slate-900 border border-slate-800 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-emerald-500"
        />
        <button
          type="submit"
          disabled={running || !input.trim()}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-500 text-slate-950 text-xs font-semibold hover:bg-emerald-400 disabled:opacity-50 transition-colors"
        >
          <Send className="w-3.5 h-3.5" />
          Run
        </button>
      </form>
    </section>
  );
};
