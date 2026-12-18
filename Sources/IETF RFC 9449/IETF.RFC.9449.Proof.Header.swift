public import IETF_RFC
public import IETF_RFC_8259

extension IETF.RFC.`9449`.Proof {

    @frozen public struct Header: Hashable, Sendable {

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

    public init(json: IETF.RFC.`8259`.Object) throws(IETF.RFC.`9449`.Error) {
        let type = try IETF.RFC.`9449`.JSON.string(json, "typ")
        guard type.lowercased() == Self.type else {
            throw .init(.invalidProof, reason: "the type is '\(type)', not '\(Self.type)'")
        }
        let algorithm = try IETF.RFC.`9449`.JSON.string(json, "alg")
        guard let key = json["jwk"]?.object else {
            throw .init(.invalidProof, reason: "the member 'jwk' is missing or not an object")
        }
        try self.init(algorithm: algorithm, key: key)
    }

    public var json: IETF.RFC.`8259`.Object {
        .init([
            (key: "typ", value: .string(Self.type)),
            (key: "alg", value: .string(algorithm)),
            (key: "jwk", value: .object(key)),
        ])
    }
}
