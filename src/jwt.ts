// Unverified JWT decoding + RFC 7638 JWK thumbprints — moved to @aauth/agent
// (aauth-dev/proxy#40); re-exported so imports from @aauth/proxy keep working.

export { agentTokenPs, decodeJwtHeader, decodeJwtPayload, jwkThumbprint, jwtExp } from '@aauth/agent'
