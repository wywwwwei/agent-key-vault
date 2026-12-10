import type { DurableAuthorityStore } from "../infrastructure";
import { AuthorityKernel } from "../kernel/authorityKernel";

export function createConfiguredAuthorityKernel(
  durableStore?: DurableAuthorityStore
): AuthorityKernel {
  return new AuthorityKernel({ durableStore });
}
