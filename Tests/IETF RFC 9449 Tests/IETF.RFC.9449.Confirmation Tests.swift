import IETF_RFC_9449
import Testing

@Suite struct `IETF.RFC.9449.Confirmation Tests` {

    @Test
    func `6.1 a token without a readable thumbprint is an invalid token`() {
        let cases: [(IETF.RFC.`8259`.Object, String)] = [
            ([:], "the token has no 'cnf' object"),
            (["cnf": "a"], "the token has no 'cnf' object"),
            (["cnf": [:]], "the 'cnf' object has no 'jkt' string"),
            (["cnf": ["jkt": 1]], "the 'cnf' object has no 'jkt' string"),
            (["cnf": ["jkt": "abcd"]], "a SHA-256 hash has 32 bytes"),
            (["cnf": ["jkt": "?"]], "the hash is not unpadded Base64URL"),
        ]
        for (claims, reason) in cases {
            #expect(throws: IETF.RFC.`9449`.Error(.invalidToken, reason: reason)) {
                try IETF.RFC.`9449`.Confirmation(claims: claims)
            }
        }
    }
}
