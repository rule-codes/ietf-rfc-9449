import IETF_RFC_9449
import Testing

enum `IETF.RFC.9449 Tests` {}

extension `IETF.RFC.9449 Tests` {
    @Suite struct `RFC Example` {}
    @Suite struct Unit {}
    @Suite struct `Edge Case` {}
}

extension `IETF.RFC.9449 Tests` {

    typealias Proof = IETF.RFC.`9449`.Proof

    static let example =
        "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6Ik"
        + "VDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFVZldWQVdCR"
        + "nMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5VERWclUwQ2R2R1JE"
        + "QSIsImNydiI6IlAtMjU2In19.eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIj"
        + "oiUE9TVCIsImh0dSI6Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwia"
        + "WF0IjoxNTYyMjYyNjE2fQ.2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg"
        + "4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg"

    static let key: IETF.RFC.`8259`.Object = [
        "kty": "EC",
        "x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
        "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
        "crv": "P-256",
    ]

    static func expectation(
        nonce: IETF.RFC.`9449`.Nonce? = nil,
        accessToken: IETF.RFC.`9449`.Hash? = nil
    ) -> Proof.Expectation {
        .init(
            method: "POST",
            target: "https://server.example.com/token",
            issued: 1_562_262_556...1_562_262_676,
            algorithms: ["ES256", "PS256"],
            nonce: nonce,
            accessToken: accessToken
        )
    }

    static func proof(
        nonce: IETF.RFC.`9449`.Nonce? = nil,
        accessToken: IETF.RFC.`9449`.Hash? = nil
    ) throws(IETF.RFC.`9449`.Error) -> Proof {
        let unsigned = try Proof.Unsigned(
            header: .init(algorithm: "ES256", key: key),
            claims: .init(
                identifier: "-BwC3ESc6acc2lTc",
                method: "POST",
                target: "https://server.example.com/token",
                issued: 1_562_262_616,
                accessToken: accessToken,
                nonce: nonce
            )
        )
        return try unsigned.signed([1, 2, 3].map(Byte.init(bitPattern:)))
    }
}

extension `IETF.RFC.9449 Tests`.`RFC Example` {

    @Test
    func `4.1 the example proof carries its header and claims`() throws {
        let proof = try IETF.RFC.`9449`.Proof(`IETF.RFC.9449 Tests`.example)
        #expect(proof.header.algorithm == "ES256")
        #expect(proof.header.key == `IETF.RFC.9449 Tests`.key)
        #expect(proof.claims.identifier == "-BwC3ESc6acc2lTc")
        #expect(proof.claims.method == "POST")
        #expect(proof.claims.target == "https://server.example.com/token")
        #expect(proof.claims.issued == 1_562_262_616)
        #expect(proof.claims.accessToken == nil)
        #expect(proof.claims.nonce == nil)
        #expect(proof.signature.count == 64)
        #expect(proof.text == `IETF.RFC.9449 Tests`.example)
        try proof.check(`IETF.RFC.9449 Tests`.expectation())
    }

    @Test
    func `4.1 the signing input is the first two parts of the proof`() throws {
        let proof = try IETF.RFC.`9449`.Proof(`IETF.RFC.9449 Tests`.example)
        let parts = `IETF.RFC.9449 Tests`.example.split(separator: ".")
        #expect(String(decoding: proof.signingInput.map(\.bitPattern), as: UTF8.self) == "\(parts[0]).\(parts[1])")
    }

    @Test
    func `4.2 an unsigned proof has the signing input of the proof signed from it`() throws {
        let unsigned = try IETF.RFC.`9449`.Proof.Unsigned(
            header: .init(algorithm: "ES256", key: `IETF.RFC.9449 Tests`.key),
            claims: .init(
                identifier: "-BwC3ESc6acc2lTc",
                method: "POST",
                target: "https://server.example.com/token",
                issued: 1_562_262_616
            )
        )
        let proof = try unsigned.signed([1, 2, 3].map(Byte.init(bitPattern:)))
        #expect(!unsigned.signingInput.isEmpty)
        #expect(unsigned.signingInput == proof.signingInput)
    }

    @Test
    func `7.1 the example credentials and challenge`() throws {
        let credentials = try IETF.RFC.`9449`.Credentials(
            field: "DPoP Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"
        )
        #expect(credentials.token == "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU")
        let challenge = try IETF.RFC.`9449`.Challenge(
            field: #"DPoP error="invalid_token", error_description="Invalid DPoP key binding", algs="ES256""#
        )
        #expect(challenge == .init(error: .invalidToken, explanation: "Invalid DPoP key binding", algorithms: ["ES256"]))
    }

    @Test
    func `7.1 the example ath is a SHA-256 hash`() throws {
        let hash = try IETF.RFC.`9449`.Hash("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo")
        #expect(hash.digest.count == 32)
        #expect(hash.text == "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo")
    }

    @Test
    func `6.1 the example cnf binds the token to a key thumbprint`() throws {
        let claims: IETF.RFC.`8259`.Object = [
            "sub": "someone@example.com",
            "cnf": ["jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"],
        ]
        let confirmation = try IETF.RFC.`9449`.Confirmation(claims: claims)
        #expect(confirmation.thumbprint.text == "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")
        #expect(confirmation.json == ["jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"])
        try confirmation.check(.init("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"))
    }

    @Test
    func `8 the example nonce challenge`() throws {
        let challenge = try IETF.RFC.`9449`.Challenge(
            field: #"DPoP error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof""#
        )
        #expect(challenge.error == .useNonce)
        #expect(try IETF.RFC.`9449`.Nonce("eyJ7S_zG.eyJH0-Z.HX4w-7v").value == "eyJ7S_zG.eyJH0-Z.HX4w-7v")
    }
}

extension `IETF.RFC.9449 Tests`.Unit {

    @Test
    func `4.2 a proof built and signed reads back equal`() throws {
        let accessToken = try IETF.RFC.`9449`.Hash("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo")
        let nonce = try IETF.RFC.`9449`.Nonce("eyJ7S_zG.eyJH0-Z.HX4w-7v")
        let proof = try `IETF.RFC.9449 Tests`.proof(nonce: nonce, accessToken: accessToken)
        let read = try IETF.RFC.`9449`.Proof(fields: [proof.text])
        #expect(read == proof)
        #expect(read.claims.accessToken == accessToken)
        #expect(read.claims.nonce == nonce)
        try read.check(`IETF.RFC.9449 Tests`.expectation(nonce: nonce, accessToken: accessToken))
    }

    @Test
    func `4.2 claims read from their JSON object are equal`() throws {
        let claims = try `IETF.RFC.9449 Tests`.Proof.Claims(
            identifier: "-BwC3ESc6acc2lTc",
            method: "POST",
            target: "https://server.example.com/token",
            issued: 1_562_262_616,
            accessToken: .init("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"),
            nonce: .init("eyJ7S_zG.eyJH0-Z.HX4w-7v")
        )
        #expect(try `IETF.RFC.9449 Tests`.Proof.Claims(json: claims.json) == claims)
    }

    @Test
    func `4.3 htu is compared without query and fragment`() throws {
        let proof = try `IETF.RFC.9449 Tests`.proof()
        var expectation = `IETF.RFC.9449 Tests`.expectation()
        expectation.target = "https://server.example.com/token?a=b#c"
        try proof.check(expectation)
    }

    @Test
    func `7.1 credentials write the DPoP scheme`() throws {
        let credentials = try IETF.RFC.`9449`.Credentials(token: "abc.def")
        #expect(credentials.field == "DPoP abc.def")
        #expect(try IETF.RFC.`9449`.Credentials(field: "  dpop   abc.def ") == credentials)
    }

    @Test
    func `7.1 a challenge writes its parameters in order and reads back`() throws {
        let challenge = IETF.RFC.`9449`.Challenge(
            realm: "api",
            scope: "read",
            error: .invalidProof,
            explanation: #"a "quoted" word"#,
            algorithms: ["ES256", "PS256"]
        )
        #expect(
            challenge.field
                == #"DPoP realm="api", scope="read", error="invalid_dpop_proof", error_description="a \"quoted\" word", algs="ES256 PS256""#
        )
        #expect(try IETF.RFC.`9449`.Challenge(field: challenge.field) == challenge)
        #expect(IETF.RFC.`9449`.Challenge().field == "DPoP")
    }

    @Test
    func `4.1 the field names`() {
        #expect(IETF.RFC.`9449`.Field.proof == "DPoP")
        #expect(IETF.RFC.`9449`.Field.nonce == "DPoP-Nonce")
    }
}

extension `IETF.RFC.9449 Tests`.`Edge Case` {

    @Test
    func `4.3 more than one DPoP field is refused`() throws {
        let text = `IETF.RFC.9449 Tests`.example
        #expect(throws: IETF.RFC.`9449`.Error.self) { try IETF.RFC.`9449`.Proof(fields: [text, text]) }
        #expect(throws: IETF.RFC.`9449`.Error.self) { try IETF.RFC.`9449`.Proof(fields: []) }
    }

    @Test
    func `4.3 another method or target is refused`() throws {
        let proof = try `IETF.RFC.9449 Tests`.proof()
        var expectation = `IETF.RFC.9449 Tests`.expectation()
        expectation.method = "GET"
        #expect(throws: IETF.RFC.`9449`.Error.self) { try proof.check(expectation) }
        expectation = `IETF.RFC.9449 Tests`.expectation()
        expectation.target = "https://server.example.com/other"
        #expect(throws: IETF.RFC.`9449`.Error.self) { try proof.check(expectation) }
    }

    @Test
    func `4.3 an algorithm the server does not accept is refused`() throws {
        let proof = try `IETF.RFC.9449 Tests`.proof()
        var expectation = `IETF.RFC.9449 Tests`.expectation()
        expectation.algorithms = ["EdDSA"]
        #expect(throws: IETF.RFC.`9449`.Error.self) { try proof.check(expectation) }
    }

    @Test
    func `4.3 iat outside the window is refused`() throws {
        let proof = try `IETF.RFC.9449 Tests`.proof()
        var expectation = `IETF.RFC.9449 Tests`.expectation()
        expectation.issued = 0...1_562_262_615
        #expect(throws: IETF.RFC.`9449`.Error.self) { try proof.check(expectation) }
    }

    @Test
    func `8 a missing or other nonce asks for the nonce`() throws {
        let nonce = try IETF.RFC.`9449`.Nonce("server-nonce")
        let proof = try `IETF.RFC.9449 Tests`.proof()
        #expect(throws: IETF.RFC.`9449`.Error(.useNonce, reason: "the proof does not carry the nonce the server gave")) {
            try proof.check(`IETF.RFC.9449 Tests`.expectation(nonce: nonce))
        }
    }

    @Test
    func `4.3 a missing or other ath is refused`() throws {
        let hash = try IETF.RFC.`9449`.Hash("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo")
        let proof = try `IETF.RFC.9449 Tests`.proof()
        #expect(throws: IETF.RFC.`9449`.Error(.invalidProof, reason: "'ath' does not match the access token")) {
            try proof.check(`IETF.RFC.9449 Tests`.expectation(accessToken: hash))
        }
    }

    @Test
    func `4.2 a symmetric or none algorithm is refused`() {
        #expect(throws: IETF.RFC.`9449`.Error.self) {
            try IETF.RFC.`9449`.Proof.Header(algorithm: "none", key: `IETF.RFC.9449 Tests`.key)
        }
        #expect(throws: IETF.RFC.`9449`.Error.self) {
            try IETF.RFC.`9449`.Proof.Header(algorithm: "HS256", key: `IETF.RFC.9449 Tests`.key)
        }
    }

    @Test
    func `4.2 a key with a private member is refused`() {
        var key = `IETF.RFC.9449 Tests`.key
        key["d"] = "secret"
        #expect(throws: IETF.RFC.`9449`.Error(.invalidProof, reason: "the key holds the private member 'd'")) {
            try IETF.RFC.`9449`.Proof.Header(algorithm: "ES256", key: key)
        }
    }

    @Test
    func `4.2 a proof of another type or without signature is refused`() throws {
        let jwt = try IETF.RFC.`7519`.JWT(
            header: Array(#"{"typ":"JWT","alg":"ES256","jwk":{"kty":"EC"}}"#.utf8).map(Byte.init(bitPattern:)),
            payload: Array(#"{"jti":"a","htm":"GET","htu":"https://a.example","iat":1}"#.utf8).map(Byte.init(bitPattern:)),
            signature: [Byte(bitPattern: 1)]
        )
        #expect(throws: IETF.RFC.`9449`.Error(.invalidProof, reason: "the type is 'JWT', not 'dpop+jwt'")) {
            try IETF.RFC.`9449`.Proof(jwt.rawValue)
        }
        let parts = `IETF.RFC.9449 Tests`.example.split(separator: ".")
        #expect(throws: IETF.RFC.`9449`.Error(.invalidProof, reason: "the proof has no signature")) {
            try IETF.RFC.`9449`.Proof("\(parts[0]).\(parts[1]).")
        }
    }

    @Test
    func `8.1 a nonce outside NQCHAR is refused`() {
        #expect(throws: IETF.RFC.`9449`.Error.self) { try IETF.RFC.`9449`.Nonce("a b") }
        #expect(throws: IETF.RFC.`9449`.Error.self) { try IETF.RFC.`9449`.Nonce(#"a"b"#) }
        #expect(throws: IETF.RFC.`9449`.Error.self) { try IETF.RFC.`9449`.Nonce("") }
    }

    @Test
    func `6.1 a hash that is not 32 bytes or padded is refused`() {
        #expect(throws: IETF.RFC.`9449`.Error.self) { try IETF.RFC.`9449`.Hash("abcd") }
        #expect(throws: IETF.RFC.`9449`.Error.self) {
            try IETF.RFC.`9449`.Hash("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo=")
        }
    }

    @Test
    func `6.1 another key thumbprint is refused as invalid_token`() throws {
        let confirmation = IETF.RFC.`9449`.Confirmation(
            thumbprint: try .init("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I")
        )
        #expect(throws: IETF.RFC.`9449`.Error.self) {
            try confirmation.check(.init("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"))
        }
        #expect(throws: IETF.RFC.`9449`.Error.self) { try IETF.RFC.`9449`.Confirmation(claims: [:]) }
    }

    @Test
    func `7.1 credentials of another scheme or a malformed token are refused`() {
        #expect(throws: IETF.RFC.`9449`.Error.self) { try IETF.RFC.`9449`.Credentials(field: "Bearer abc") }
        #expect(throws: IETF.RFC.`9449`.Error.self) { try IETF.RFC.`9449`.Credentials(field: "DPoP ab=cd") }
        #expect(throws: IETF.RFC.`9449`.Error.self) { try IETF.RFC.`9449`.Credentials(field: "DPoP") }
        #expect(throws: IETF.RFC.`9449`.Error.self) { try IETF.RFC.`9449`.Credentials(field: "DPoP   ") }
    }
}
