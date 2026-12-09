export {
  enforceHttpSecurityBoundary,
  isOriginAllowedForDaemon,
  resolveDaemonServerTransport,
  sendJson,
  type DaemonTlsOptions,
} from "./authMiddleware";
export {
  InProcessCoreTransport,
  UdsCoreClient,
  UdsCoreServer,
  type CoreAuthorityPort,
  type CoreCommandContext,
  type CoreCommandError,
  type CoreCommandRequest,
  type CoreCommandResult,
  type GatewayAuthenticatedSession,
} from "./coreTransport";
export { createGatewayHandler, type GatewayOptions } from "./server";
export { resolveDefaultWebDistDir, tryServeWebUi } from "./staticUiHandler";
