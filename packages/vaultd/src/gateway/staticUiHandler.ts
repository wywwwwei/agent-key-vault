import { existsSync, readFileSync } from "node:fs";
import type { ServerResponse } from "node:http";
import { extname, join, normalize, resolve } from "node:path";

const STATIC_MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".wasm": "application/wasm",
};

export function resolveDefaultWebDistDir(): string | undefined {
  const candidates = [
    process.env.AGENT_VAULT_WEB_DIR,
    resolve(process.cwd(), "dist/web"),
    resolve(process.cwd(), "dist"),
  ].filter((p): p is string => Boolean(p));

  for (const dir of candidates) {
    if (existsSync(join(dir, "index.html"))) {
      return dir;
    }
  }
  return undefined;
}

export function tryServeWebUi(
  reqPath: string,
  res: ServerResponse,
  webDistDir: string | undefined,
  loopbackAdminToken: string | undefined,
  injectLoopbackAdminToken: boolean
): boolean {
  if (!webDistDir) return false;

  const cleanPath = reqPath === "/" ? "/index.html" : reqPath;
  const relPath = normalize(cleanPath).replace(/^(\.\.[/\\])+/, "").replace(/^[/\\]+/, "");
  const fullPath = resolve(webDistDir, relPath);
  const rootResolved = resolve(webDistDir);
  if (
    fullPath !== rootResolved &&
    !fullPath.startsWith(`${rootResolved}/`) &&
    !fullPath.startsWith(`${rootResolved}\\`)
  ) {
    return false;
  }

  const targetFile = existsSync(fullPath)
    ? fullPath
    : cleanPath === "/index.html"
      ? join(rootResolved, "index.html")
      : null;
  if (!targetFile || !existsSync(targetFile)) {
    return false;
  }

  const ext = extname(targetFile).toLowerCase();
  res.statusCode = 200;
  res.setHeader("Content-Type", STATIC_MIME_TYPES[ext] || "application/octet-stream");
  res.setHeader("X-Content-Type-Options", "nosniff");

  if (ext === ".html") {
    res.setHeader("Cache-Control", "no-store");
    let html = readFileSync(targetFile, "utf8");
    if (injectLoopbackAdminToken && loopbackAdminToken) {
      html = html.replace(
        "</head>",
        `  <meta name="x-vaultd-admin-token" content="${loopbackAdminToken}" />\n  </head>`
      );
    }
    res.end(html);
    return true;
  }

  res.setHeader("Cache-Control", "public, max-age=31536000, immutable");
  res.end(readFileSync(targetFile));
  return true;
}
