import React, { useState } from "react";
import { Check, Copy, Terminal, X } from "lucide-react";

interface McpSetupModalProps {
  open: boolean;
  onClose: () => void;
}

const MCP_CONFIG_SNIPPET = JSON.stringify(
  {
    mcpServers: {
      "agent-key-vault": {
        command: "node",
        args: ["/path/to/agent-key-vault/dist-mcp/server.mjs"],
        env: {
          AGENT_VAULT_PATH: "~/.agent-key-vault/vault.json",
        },
      },
    },
  },
  null,
  2
);

export const McpSetupModal: React.FC<McpSetupModalProps> = ({ open, onClose }) => {
  const [copied, setCopied] = useState(false);

  if (!open) return null;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(MCP_CONFIG_SNIPPET);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard may be unavailable
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="w-full max-w-lg rounded-xl bg-slate-900 border border-slate-700/80 shadow-2xl overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-emerald-400" />
            <h3 className="text-sm font-semibold text-slate-100">
              Connect External AI Agents via Local MCP
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-200 p-1"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-4 space-y-3 text-xs text-slate-300">
          <p className="text-slate-400 leading-relaxed">
            Cursor, Claude Desktop, Antigravity, and OpenClaw connect to this Vault via the{" "}
            <strong className="text-slate-200">Local MCP Server</strong>. External agents only see{" "}
            <code className="text-emerald-300">{"{{vault.*}}"}</code> placeholders and every{" "}
            <code className="text-sky-300">vault_http_request</code> call appears live in your Audit Log.
          </p>

          <div className="rounded-lg bg-slate-950 border border-slate-800 p-2.5 space-y-1">
            <div className="text-[11px] text-slate-400">1. Build the MCP binary once:</div>
            <code className="block font-mono text-[11px] text-emerald-300">
              npm run build:mcp
            </code>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] text-slate-400">
                2. Add to your MCP client config (replace path):
              </span>
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1 text-[11px] px-2 py-0.5 rounded bg-slate-800 text-slate-200 hover:bg-slate-700"
              >
                {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                {copied ? "Copied" : "Copy JSON"}
              </button>
            </div>
            <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 font-mono text-[11px] text-slate-200 overflow-x-auto">
              {MCP_CONFIG_SNIPPET}
            </pre>
          </div>

          <div className="rounded-lg bg-slate-950/60 border border-slate-800/80 p-2.5 text-[11px] text-slate-400 space-y-1">
            <div className="font-medium text-slate-300">Exposed MCP Tools:</div>
            <div>• <code className="text-emerald-300">vault_list_capabilities</code> — list placeholders &amp; allowlists (no plaintext returned to Agent)</div>
            <div>• <code className="text-emerald-300">vault_http_request</code> — execute policy-checked HTTPS requests</div>
            <div>• <code className="text-emerald-300">vault_audit_recent</code> — inspect recent entries &amp; verify chain integrity</div>
          </div>

          <div className="flex justify-end pt-1">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-1.5 rounded-lg bg-slate-800 text-slate-200 hover:bg-slate-700"
            >
              Done
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
