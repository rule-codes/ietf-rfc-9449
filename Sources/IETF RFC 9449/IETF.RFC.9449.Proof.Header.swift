public import IETF_RFC
public import IETF_RFC_7515
public import IETF_RFC_8259

extension IETF.RFC.`9449`.Proof {

    @frozen public struct Header: Hashable {

        public let algorithm: String

        public let key: IETF.RFC.`8259`.Object

        public init(algorithm: String, key: IETF.RFC.`8259`.Object) throws(IETF.RFC.`9449`.Error) {
            guard !algorithm.isEmpty, algorithm != "none", !algorithm.hasPrefix("HS") else {
                throw .init(.invalidProof, reason: "'\(algorithm)' is not an asymmetric signature algorithm")
            }
            guard key["kty"]?.string != nil else {
                throw .init(.invalidProof, reason: "the key has no 'kty'")
            }
            for member in Self.privateMembers where key[member] != nil {
                throw .init(.invalidProof, reason: "the key holds the private member '\(member)'")
            }
            self.algorithm = algorithm
            self.key = key
        }
    }
}

extension IETF.RFC.`9449`.Proof.Header {

    public static let type = "dpop+jwt"

    public static let privateMembers = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]

    public init(_ header: IETF.RFC.`7515`.Header) throws(IETF.RFC.`9449`.Error) {
        guard let type = header.type else {
            throw .init(.invalidProof, reason: "the member 'typ' is missing")
        }
        guard type.lowercased() == Self.type else {
            throw .init(.invalidProof, reason: "the type is '\(type)', not '\(Self.type)'")
        }
        guard let key = header.key else {
            throw .init(.invalidProof, reason: "the member 'jwk' is missing")
        }
        try self.init(algorithm: header.algorithm, key: key)
    }
}
