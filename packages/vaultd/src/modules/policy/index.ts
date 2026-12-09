import {
  clearRateLimitWindow,
  defaultPolicyForService,
  evaluatePolicy,
  slugifyPlaceholder,
  summarizePolicy,
  type EvaluatePolicyOptions,
} from "./policyEngine";
import {
  InMemoryRateLimitStore,
  PersistentRateLimitStore,
  PolicyRepository,
  RATE_LIMIT_STORAGE_KEY,
  type RateLimitStore,
} from "./policyRepository";

export type { EvaluatePolicyOptions, RateLimitStore };
export {
  clearRateLimitWindow,
  defaultPolicyForService,
  evaluatePolicy,
  InMemoryRateLimitStore,
  PersistentRateLimitStore,
  PolicyRepository,
  RATE_LIMIT_STORAGE_KEY,
  slugifyPlaceholder,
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
  slugifyPlaceholder,
};
