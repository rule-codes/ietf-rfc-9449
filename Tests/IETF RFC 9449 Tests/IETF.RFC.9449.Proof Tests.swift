import IETF_RFC_9449
import Testing

@Suite struct `IETF.RFC.9449.Proof Tests` {

    typealias Proof = IETF.RFC.`9449`.Proof

    static func unsigned(
        target: String = "https://a.example/token",
        accessToken: IETF.RFC.`9449`.Hash? = nil,
        nonce: IETF.RFC.`9449`.Nonce? = nil
    ) throws(IETF.RFC.`9449`.Error) -> Proof.Unsigned {
        try .init(
            header: .init(algorithm: "ES256", key: ["kty": "EC"]),
            claims: .init(
                identifier: "a",
                method: "GET",
                target: target,
                issued: 10,
                accessToken: accessToken,
                nonce: nonce
            )
        )
    }

    static let expectation = Proof.Expectation(
        method: "GET",
        target: "https://a.example/token",
        issued: 10...10,
        algorithms: ["ES256"]
    )

    @Test
    func `4.3 the number of DPoP fields is part of the reason`() {
        #expect(throws: IETF.RFC.`9449`.Error(.invalidProof, reason: "the request has no DPoP field")) {
            try Proof(fields: [])
        }
        #expect(throws: IETF.RFC.`9449`.Error(.invalidProof, reason: "the request has more than one DPoP field")) {
            try Proof(fields: ["a", "b"])
        }
    }

    @Test
    func `4.3 a text that is no token is an invalid proof`() {
        let error = #expect(throws: IETF.RFC.`9449`.Error.self) { try Proof("a.b") }
        #expect(error?.code == .invalidProof)
    }

    @Test
    func `4.2 an empty signature is refused`() throws {
        let unsigned = try Self.unsigned()
        #expect(throws: IETF.RFC.`9449`.Error(.invalidProof, reason: "the proof has no signature")) {
            try unsigned.signed([])
        }
    }

    @Test(arguments: ["", "?", "#", "?a=b", "#a", "?a#b", "#a?b"])
    func `4.3 query and fragment of either target do not count`(suffix: String) throws {
        let proof = try Self.unsigned(target: "https://a.example/token\(suffix)").signed([Byte(bitPattern: 1)])
        try proof.check(Self.expectation)
        var expectation = Self.expectation
        expectation.target += suffix
        try proof.check(expectation)
        expectation.target = "https://a.example/tokens\(suffix)"
        #expect(throws: IETF.RFC.`9449`.Error.self) { try proof.check(expectation) }
    }

    @Test
    func `4.3 another ath or nonce than expected is refused`() throws {
        let hash = try IETF.RFC.`9449`.Hash("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo")
        let other = try IETF.RFC.`9449`.Hash("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")
        let proof = try Self.unsigned(accessToken: hash, nonce: .init("n")).signed([Byte(bitPattern: 1)])
        try proof.check(Self.expectation)
        var expectation = Self.expectation
        expectation.accessToken = hash
        expectation.nonce = try .init("n")
        try proof.check(expectation)
        expectation.accessToken = other
        #expect(throws: IETF.RFC.`9449`.Error(.invalidProof, reason: "'ath' does not match the access token")) {
            try proof.check(expectation)
        }
        expectation.nonce = try .init("m")
        #expect(
            throws: IETF.RFC.`9449`.Error(.useNonce, reason: "the proof does not carry the nonce the server gave")
        ) {
            try proof.check(expectation)
        }
    }
}
