import IETF_RFC_9449
import Testing

@Suite struct `IETF.RFC.9449.Proof.Header Tests` {

    typealias Header = IETF.RFC.`9449`.Proof.Header

    @Test
    func `4.2 a header without type, key or key type is refused with its reason`() throws {
        let untyped = try IETF.RFC.`7515`.Header(algorithm: "ES256", key: ["kty": "EC"])
        #expect(throws: IETF.RFC.`9449`.Error(.invalidProof, reason: "the member 'typ' is missing")) {
            try Header(untyped)
        }
        let keyless = try IETF.RFC.`7515`.Header(algorithm: "ES256", type: Header.type)
        #expect(throws: IETF.RFC.`9449`.Error(.invalidProof, reason: "the member 'jwk' is missing")) {
            try Header(keyless)
        }
        #expect(throws: IETF.RFC.`9449`.Error(.invalidProof, reason: "the key has no 'kty'")) {
            try Header(algorithm: "ES256", key: ["crv": "P-256"])
        }
    }

    @Test
    func `4.2 the type is read in any case`() throws {
        let header = try IETF.RFC.`7515`.Header(algorithm: "ES256", key: ["kty": "EC"], type: "DPoP+JWT")
        #expect(try Header(header) == Header(algorithm: "ES256", key: ["kty": "EC"]))
    }

    @Test(arguments: ["", "none", "HS256", "HS512"])
    func `4.2 an algorithm without a public key is refused`(algorithm: String) {
        #expect(
            throws: IETF.RFC.`9449`.Error(
                .invalidProof,
                reason: "'\(algorithm)' is not an asymmetric signature algorithm"
            )
        ) {
            try Header(algorithm: algorithm, key: ["kty": "EC"])
        }
    }

    @Test(arguments: ["d", "p", "q", "dp", "dq", "qi", "oth", "k"])
    func `4.2 each private member of a key is refused`(member: String) {
        var key: IETF.RFC.`8259`.Object = ["kty": "RSA"]
        key[member] = "secret"
        #expect(
            throws: IETF.RFC.`9449`.Error(.invalidProof, reason: "the key holds the private member '\(member)'")
        ) {
            try Header(algorithm: "RS256", key: key)
        }
    }
}
