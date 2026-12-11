import React, { useEffect, useState } from "react";
import { Check, Copy, RefreshCw, Terminal } from "lucide-react";
import { useI18n } from "../i18n";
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
  const { t } = useI18n();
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
      setError(err instanceof Error ? err.message : t("mcp.errLoad"));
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
      title={t("mcp.title")}
      icon={<Terminal className="w-4 h-4 text-emerald-400 shrink-0" />}
    >
      <div className="space-y-3.5 text-xs text-slate-300">
        <p className="text-slate-400 leading-relaxed">
          {t("mcp.intro1")}{" "}
          <strong className="text-slate-200">{t("mcp.introStrong")}</strong>
          {t("mcp.intro2")}{" "}
          <code className="text-emerald-300">{"{{vault.*}}"}</code>{" "}
          {t("mcp.intro3")}{" "}
          <code className="text-sky-300">vault_http_request</code>{" "}
          {t("mcp.intro4")}
        </p>

        <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-1">
          <div className="text-xs text-slate-400">{t("mcp.step1")}</div>
          <code className="block font-mono text-xs text-emerald-300">npm run build:mcp</code>
        </div>

        {setup && (
          <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-1 text-xs">
            <div className="flex justify-between gap-2">
              <span className="text-slate-400 shrink-0">{t("mcp.entryLabel")}</span>
              <code className="font-mono text-emerald-300 break-all text-right">{setup.mcpEntryPath}</code>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-400 shrink-0">{t("mcp.vaultFileLabel")}</span>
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
              {t("mcp.retryBtn")}
            </button>
          </div>
        )}

        <div className="space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-xs text-slate-400">{t("mcp.step2")}</span>
            <div className="flex items-center gap-1.5">
              {onLoadSetup && (
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => void loadConfig()}
                  aria-label={t("mcp.refreshAria")}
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
                {copied ? t("mcp.copiedBtn") : t("mcp.copyBtn")}
              </button>
            </div>
          </div>
          <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 font-mono text-xs text-slate-200 overflow-x-auto">
            {loading && !setup ? t("mcp.resolving") : snippet}
          </pre>
        </div>

        <div className="rounded-lg bg-slate-950/60 border border-slate-800/80 p-3 text-xs text-slate-400 space-y-1">
          <div className="font-medium text-slate-300">{t("mcp.toolsTitle")}</div>
          <div>
            • <code className="text-emerald-300">vault_list_capabilities</code> — {t("mcp.toolList")}
          </div>
          <div>
            • <code className="text-emerald-300">vault_http_request</code> — {t("mcp.toolRequest")}
          </div>
          <div>
            • <code className="text-emerald-300">vault_audit_recent</code> — {t("mcp.toolAudit1")}{" "}
            <code className="text-sky-300">/v1/audit/self</code>
          </div>
        </div>

        <div className="flex justify-end pt-1">
          <button
            type="button"
            onClick={onClose}
            className="min-h-[44px] px-4 py-2 rounded-lg bg-slate-800 text-slate-200 hover:bg-slate-700 font-medium"
          >
            {t("mcp.doneBtn")}
          </button>
        </div>
      </div>
    </Dialog>
  );
};
