import {
  defaultPolicyForService,
  evaluatePolicy,
  PersistentRateLimitStore,
  type RateLimitStore,
  summarizePolicy,
} from "../../domain/policyEngine";

export type { RateLimitStore };
export {
  defaultPolicyForService,
  evaluatePolicy,
  PersistentRateLimitStore,
  summarizePolicy,
};

/**
 * Policy capability owner: Host/Path/Method/Expiration/RateLimit rules.
 * Never performs network transport or key decryption.
 */
export const PolicyModule = {
  evaluate: evaluatePolicy,
  defaultForService: defaultPolicyForService,
  summarize: summarizePolicy,
};
