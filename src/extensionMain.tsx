import React, { useEffect, useState } from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./index.css";

function extractGitHubRepoFromUrl(url?: string): string | undefined {
  if (!url) return undefined;
  try {
    const parsed = new URL(url);
    if (parsed.hostname !== "github.com") return undefined;
    const parts = parsed.pathname.split("/").filter(Boolean);
    if (parts.length >= 2) {
      return `${parts[0]}/${parts[1]}`;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

const ExtensionRoot: React.FC = () => {
  const [activeTabRepo, setActiveTabRepo] = useState<string | undefined>(undefined);

  useEffect(() => {
    if (typeof chrome !== "undefined" && chrome.tabs?.query) {
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        const repo = extractGitHubRepoFromUrl(tabs[0]?.url);
        if (repo) setActiveTabRepo(repo);
      });
    }
  }, []);

  return <App compact={true} activeTabRepo={activeTabRepo} />;
};

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <ExtensionRoot />
  </React.StrictMode>
);
