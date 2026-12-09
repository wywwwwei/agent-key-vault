import React, { useEffect, useState } from "react";
import { Check, Copy, RefreshCw, Terminal } from "lucide-react";
import { Dialog } from "./Dialog";

export interface McpSetupPayload {
  mcpEntryPath: string;
  vaultFilePath: string;
  configJson: string;
}

interface McpSetupModalProps {
  open: boolean;
  onClose: () => void;
  onLoadSetup?: () => Promise<McpSetupPayload>;
}

export const McpSetupModal: React.FC<McpSetupModalProps> = ({ open, onClose, onLoadSetup }) => {
  const [copied, setCopied] = useState(false);
  const [setup, setSetup] = useState<McpSetupPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadConfig = async () => {
    if (!onLoadSetup) return;
    setLoading(true);
    setError(null);
    try {
      const data = await onLoadSetup();
      setSetup(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load MCP paths from vaultd.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (open && onLoadSetup) {
      void loadConfig();
    }
  }, [open]);

  const snippet =
    setup?.configJson ??
    JSON.stringify(
      {
        mcpServers: {
          "agent-key-vault": {
            command: "node",
            args: ["dist/mcp/server.mjs"],
          },
        },
      },
      null,
      2
    );

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(snippet);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard may be unavailable
    }
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Connect External AI Agents via Local MCP"
      icon={<Terminal className="w-4 h-4 text-emerald-400 shrink-0" />}
    >
      <div className="space-y-3.5 text-xs text-slate-300">
        <p className="text-slate-400 leading-relaxed">
          Cursor, Claude Desktop, Antigravity, and OpenClaw connect to this Vault via the{" "}
          <strong className="text-slate-200">Local MCP Server</strong>. External agents only see{" "}
          <code className="text-emerald-300">{"{{vault.*}}"}</code> placeholders and every{" "}
          <code className="text-sky-300">vault_http_request</code> call appears live in your Audit Log.
        </p>

        <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-1">
          <div className="text-xs text-slate-400">1. Ensure the MCP server bundle is built:</div>
          <code className="block font-mono text-xs text-emerald-300">npm run build:mcp</code>
        </div>

        {setup && (
          <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-1 text-xs">
            <div className="flex justify-between gap-2">
              <span className="text-slate-400 shrink-0">MCP Entry:</span>
              <code className="font-mono text-emerald-300 break-all text-right">{setup.mcpEntryPath}</code>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-400 shrink-0">Vault File:</span>
              <code className="font-mono text-sky-300 break-all text-right">{setup.vaultFilePath}</code>
            </div>
          </div>
        )}

        {error && (
          <div className="rounded-lg bg-rose-500/10 border border-rose-500/35 px-3 py-2 text-rose-200 flex items-center justify-between gap-2">
            <span>{error}</span>
            <button
              type="button"
              onClick={() => void loadConfig()}
              className="px-2.5 py-1 rounded bg-rose-500/20 border border-rose-500/40 text-xs"
            >
              Retry
            </button>
          </div>
        )}

        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-xs text-slate-400">
              2. Copy ready-to-use MCP client config (Admin Token is never embedded):
            </span>
            <div className="flex items-center gap-1.5">
              {onLoadSetup && (
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => void loadConfig()}
                  aria-label="Refresh MCP paths"
                  className="min-h-[34px] inline-flex items-center gap-1 text-xs px-2.5 py-1 rounded bg-slate-800 text-slate-300 hover:bg-slate-700"
                >
                  <RefreshCw className={`w-3 h-3 ${loading ? "animate-spin" : ""}`} />
                </button>
              )}
              <button
                type="button"
                onClick={() => void handleCopy()}
                className="min-h-[34px] inline-flex items-center gap-1 text-xs px-2.5 py-1 rounded bg-slate-800 text-slate-200 hover:bg-slate-700"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? "Copied" : "Copy JSON"}
              </button>
            </div>
          </div>
          <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 font-mono text-xs text-slate-200 overflow-x-auto">
            {loading && !setup ? "Resolving absolute paths from vaultd..." : snippet}
          </pre>
        </div>

        <div className="rounded-lg bg-slate-950/60 border border-slate-800/80 p-3 text-xs text-slate-400 space-y-1">
          <div className="font-medium text-slate-300">Exposed MCP Tools:</div>
          <div>• <code className="text-emerald-300">vault_list_capabilities</code> — list placeholders &amp; allowlists (never plaintext)</div>
          <div>• <code className="text-emerald-300">vault_http_request</code> — execute policy-checked HTTPS requests</div>
          <div>• <code className="text-emerald-300">vault_audit_recent</code> — inspect caller-scoped entries via <code className="text-sky-300">/v1/audit/self</code></div>
        </div>

        <div className="flex justify-end pt-1">
          <button
            type="button"
            onClick={onClose}
            className="min-h-[44px] px-4 py-2 rounded-lg bg-slate-800 text-slate-200 hover:bg-slate-700 font-medium"
          >
            Done
          </button>
        </div>
      </div>
    </Dialog>
  );
};
