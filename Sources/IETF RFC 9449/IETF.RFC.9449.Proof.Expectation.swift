public import IETF_RFC

extension IETF.RFC.`9449`.Proof {

    @frozen public struct Expectation: Hashable, Sendable {

        public var method: String

        public var target: String

        public var issued: ClosedRange<Int64>

        public var algorithms: [String]

        public var nonce: IETF.RFC.`9449`.Nonce?

        public var accessToken: IETF.RFC.`9449`.Hash?

        public init(
            method: String,
            target: String,
            issued: ClosedRange<Int64>,
            algorithms: [String],
            nonce: IETF.RFC.`9449`.Nonce? = nil,
            accessToken: IETF.RFC.`9449`.Hash? = nil
        ) {
            self.method = method
            self.target = target
            self.issued = issued
            self.algorithms = algorithms
            self.nonce = nonce
            self.accessToken = accessToken
        }
    }
}

extension IETF.RFC.`9449`.Proof {

    public func check(_ expectation: Expectation) throws(IETF.RFC.`9449`.Error) {
        guard expectation.algorithms.contains(header.algorithm) else {
            throw .init(.invalidProof, reason: "the algorithm '\(header.algorithm)' is not accepted")
        }
        guard claims.method == expectation.method else {
            throw .init(.invalidProof, reason: "'htm' is '\(claims.method)', the request is '\(expectation.method)'")
        }
        guard Self.base(claims.target) == Self.base(expectation.target) else {
            throw .init(.invalidProof, reason: "'htu' is '\(claims.target)', the request is '\(expectation.target)'")
        }
        if let nonce = expectation.nonce, claims.nonce != nonce {
            throw .init(.useNonce, reason: "the proof does not carry the nonce the server gave")
        }
        guard expectation.issued.contains(claims.issued) else {
            throw .init(.invalidProof, reason: "'iat' \(claims.issued) is outside the accepted window")
        }
        if let accessToken = expectation.accessToken, claims.accessToken != accessToken {
            throw .init(.invalidProof, reason: "'ath' does not match the access token")
        }
    }

    static func base(_ target: String) -> Substring {
        let end = target.firstIndex { $0 == "?" || $0 == "#" } ?? target.endIndex
        return target[..<end]
    }
}
