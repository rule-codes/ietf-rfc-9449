import IETF_RFC_9449
import Testing

@Suite struct `IETF.RFC.9449.Proof.Claims Tests` {

    typealias Proof = IETF.RFC.`9449`.Proof

    static let header = #"{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC"}}"#

    static func proof(_ payload: String) throws -> Proof {
        let token = try IETF.RFC.`7519`.JWT(
            header: header.utf8.map(Byte.init(bitPattern:)),
            payload: payload.utf8.map(Byte.init(bitPattern:)),
            signature: [Byte(bitPattern: 1)]
        )
        return try Proof(token.rawValue)
    }

    @Test(
        arguments: [
            ("[]", "the payload is not a JSON object"),
            (#"{"htm":"GET","htu":"https://a.example","iat":1}"#, "the member 'jti' is missing"),
            (#"{"jti":"a","htu":"https://a.example","iat":1}"#, "the member 'htm' is missing"),
            (#"{"jti":"a","htm":"GET","iat":1}"#, "the member 'htu' is missing"),
            (#"{"jti":1,"htm":"GET","htu":"https://a.example","iat":1}"#, "the member 'jti' is not a string"),
            (#"{"jti":"a","htm":"GET","htu":"https://a.example","iat":1,"ath":1}"#, "the member 'ath' is not a string"),
            (#"{"jti":"a","htm":"GET","htu":"https://a.example","iat":1,"nonce":1}"#, "the member 'nonce' is not a string"),
            (#"{"jti":"","htm":"GET","htu":"https://a.example","iat":1}"#, "the member 'jti' is empty"),
            (#"{"jti":"a","htm":"","htu":"https://a.example","iat":1}"#, "the member 'htm' is empty"),
            (#"{"jti":"a","htm":"GET","htu":"","iat":1}"#, "the member 'htu' is empty"),
            (#"{"jti":"a","htm":"GET","htu":"https://a.example"}"#, "the member 'iat' is missing or not a number"),
            (#"{"jti":"a","htm":"GET","htu":"https://a.example","iat":"1"}"#, "the member 'iat' is missing or not a number"),
            (#"{"jti":"a","htm":"GET","htu":"https://a.example","iat":1.5}"#, "the member 'iat' is not a whole number of seconds"),
        ]
    )
    func `4.2 malformed claims are refused with their reason`(payload: String, reason: String) {
        #expect(throws: IETF.RFC.`9449`.Error(.invalidProof, reason: reason)) { try Self.proof(payload) }
    }

    @Test
    func `4.2 a payload that is not JSON is refused`() {
        let error = #expect(throws: IETF.RFC.`9449`.Error.self) { try Self.proof("{") }
        #expect(error?.code == .invalidProof)
        #expect(error?.reason.hasPrefix("the payload is not JSON: ") == true)
    }

    @Test
    func `4.2 the first of two equal members counts and an unknown member is ignored`() throws {
        let hash = "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"
        let claims = try Self.proof(
            #"{"other":1,"jti":"a","htm":"GET","htu":"https://a.example","iat":1,"ath":"\#(hash)","nonce":"n","#
                + #""jti":"b","htm":"PUT","htu":"https://b.example","iat":2,"ath":"b","nonce":"m"}"#
        ).claims
        let first = try Proof.Claims(
            identifier: "a",
            method: "GET",
            target: "https://a.example",
            issued: 1,
            accessToken: .init(hash),
            nonce: .init("n")
        )
        #expect(claims == first)
    }

    @Test
    func `4.2 claims are written under the names of the standard`() throws {
        let claims = try Proof.Claims(
            identifier: "a",
            method: "GET",
            target: "https://a.example",
            issued: 1,
            accessToken: .init("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"),
            nonce: .init("n")
        )
        #expect(claims.json.map(\.key) == ["jti", "htm", "htu", "iat", "ath", "nonce"])
    }
}
