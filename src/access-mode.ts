// access_mode planning — moved to @aauth/agent (aauth-dev/proxy#40); re-exported
// so imports from @aauth/proxy keep working.

export { isKnownAccessMode, KNOWN_ACCESS_MODES, planAccessMode, planReason } from '@aauth/agent'
export type { AccessModePlan, AgentSetup, KnownAccessMode } from '@aauth/agent'
