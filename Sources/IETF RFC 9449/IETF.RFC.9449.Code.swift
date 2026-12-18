public import IETF_RFC

extension IETF.RFC.`9449` {

    @frozen public enum Code: String, Hashable, Sendable, CaseIterable {

        case invalidRequest = "invalid_request"

        case invalidToken = "invalid_token"

        case insufficientScope = "insufficient_scope"

        case invalidProof = "invalid_dpop_proof"

        case useNonce = "use_dpop_nonce"
    }
}
