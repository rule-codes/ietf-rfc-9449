import IETF_RFC_9449
import Testing

@Suite struct `IETF.RFC.9449.Credentials Tests` {

    typealias Credentials = IETF.RFC.`9449`.Credentials

    static let token = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~+/=="

    @Test
    func `7.1 a token holds every character of token68 and ends in its padding`() throws {
        #expect(try Credentials(field: "DPoP \(Self.token)").token == Self.token)
    }

    @Test
    func `7.1 space before, between and after the parts is dropped`() throws {
        #expect(try Credentials(field: "\t dPoP   abc \t ").token == "abc")
    }

    @Test(arguments: ["Bearer abc", "", "DPoPabc", "DPoP\tabc"])
    func `7.1 another scheme is refused`(field: String) {
        #expect(
            throws: IETF.RFC.`9449`.Error(.invalidRequest, reason: "the credentials do not use the DPoP scheme")
        ) {
            try Credentials(field: field)
        }
    }

    @Test(arguments: ["", "=", "a=b", "a b", "a,", "é"])
    func `7.1 a token outside token68 is refused`(token: String) {
        #expect(throws: IETF.RFC.`9449`.Error(.invalidRequest, reason: "'\(token)' is not a token68")) {
            try Credentials(field: "DPoP \(token)")
        }
    }
}
