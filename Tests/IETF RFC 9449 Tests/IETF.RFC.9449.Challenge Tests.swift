import IETF_RFC_9449
import Testing

@Suite struct `IETF.RFC.9449.Challenge Tests` {

    typealias Challenge = IETF.RFC.`9449`.Challenge

    @Test(
        arguments: [
            (#"Bearer realm="api""#, "the challenge does not use the DPoP scheme"),
            ("", "the challenge does not use the DPoP scheme"),
            (#"DPoP ="api""#, "the challenge has a malformed parameter"),
            ("DPoP realm", "the challenge has a malformed parameter"),
            ("DPoP realm=", "the challenge has a parameter without a value"),
            ("DPoP realm=,", "the challenge has a parameter without a value"),
            (#"DPoP realm="api"#, "the challenge has an unterminated quoted string"),
            (#"DPoP realm="api\"#, "the challenge has an unterminated quoted string"),
            (#"DPoP realm="api" scope="read""#, "the challenge has a malformed parameter list"),
            ("DPoP realm=a\u{7F}", "the challenge has a malformed parameter list"),
            ("DPoP realm=é", "the challenge has a parameter without a value"),
            ("DPoP error=other", "the challenge names the unknown error 'other'"),
        ]
    )
    func `a malformed challenge is refused with its reason`(field: String, reason: String) {
        #expect(throws: IETF.RFC.`9449`.Error(.invalidRequest, reason: reason)) { try Challenge(field: field) }
    }

    @Test
    func `the scheme and parameter names are read in any case and with space around each part`() throws {
        let challenge = try Challenge(field: " \tdpop \t REALM \t= \t\"api\" \t, \tScope = read , error=invalid_token\t")
        #expect(challenge == .init(realm: "api", scope: "read", error: .invalidToken))
    }

    @Test
    func `an unknown parameter is ignored and a last comma is allowed`() throws {
        #expect(try Challenge(field: #"DPoP nonce="a", realm="api","#) == .init(realm: "api"))
        #expect(try Challenge(field: "DPoP") == .init())
    }

    @Test
    func `an unquoted value holds every token character of RFC 9110 and no other`() throws {
        let token = "!#$%&'*+-.0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ^_`abcdefghijklmnopqrstuvwxyz|~"
        #expect(try Challenge(field: "DPoP realm=\(token)").realm == token)
        for delimiter in "\"(),/:;<=>?@[\\]{}" where delimiter != "," {
            #expect(
                throws: IETF.RFC.`9449`.Error(
                    .invalidRequest,
                    reason: "the challenge has a malformed parameter list"
                )
            ) {
                try Challenge(field: "DPoP realm=a\(delimiter)")
            }
        }
    }

    @Test
    func `a quoted value reads each escaped character as itself`() throws {
        #expect(try Challenge(field: #"DPoP realm="a\"b\\c\d\é,=""#).realm == #"a"b\cdé,="#)
    }

    @Test(arguments: ["", "\"", "\\", "\"\u{301}", "\\\u{301}", "\u{301}", "é, a=b"])
    func `each written value reads back`(value: String) throws {
        let challenge = Challenge(realm: value, explanation: value)
        #expect(try Challenge(field: challenge.field) == challenge)
    }

    @Test
    func `a quote before a combining mark is escaped`() {
        #expect(Challenge(realm: "\"\u{301}").field == "DPoP realm=\"\\\"\u{301}\"")
    }

    @Test(arguments: IETF.RFC.`9449`.Code.allCases)
    func `each error code reads back`(code: IETF.RFC.`9449`.Code) throws {
        #expect(try Challenge(field: "DPoP error=\(code.rawValue)").error == code)
    }
}
