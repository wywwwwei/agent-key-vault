import React, { useEffect, useState } from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./index.css";

function extractActiveHost(url?: string): string | undefined {
  if (!url) return undefined;
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.hostname;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

const ExtensionRoot: React.FC = () => {
  const [activeHost, setActiveHost] = useState<string | undefined>(undefined);

  useEffect(() => {
    if (typeof chrome !== "undefined" && chrome.tabs?.query) {
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        const host = extractActiveHost(tabs[0]?.url);
        if (host) setActiveHost(host);
      });
    }
  }, []);

  return <App compact={true} activeHost={activeHost} />;
};

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <ExtensionRoot />
  </React.StrictMode>
);
