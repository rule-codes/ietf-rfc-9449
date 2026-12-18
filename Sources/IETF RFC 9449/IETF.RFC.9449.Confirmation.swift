public import IETF_RFC
public import IETF_RFC_8259

extension IETF.RFC.`9449` {

    @frozen public struct Confirmation: Hashable, Sendable {

        public let thumbprint: IETF.RFC.`9449`.Hash

        public init(thumbprint: IETF.RFC.`9449`.Hash) {
            self.thumbprint = thumbprint
        }
    }
}

extension IETF.RFC.`9449`.Confirmation {

    public static let claim = "cnf"

    public static let member = "jkt"

    public init(claims: IETF.RFC.`8259`.Object) throws(IETF.RFC.`9449`.Error) {
        guard let confirmation = claims[Self.claim]?.object else {
            throw .init(.invalidToken, reason: "the token has no '\(Self.claim)' object")
        }
        guard let text = confirmation[Self.member]?.string else {
            throw .init(.invalidToken, reason: "the '\(Self.claim)' object has no '\(Self.member)' string")
        }
        do throws(IETF.RFC.`9449`.Error) {
            self.init(thumbprint: try IETF.RFC.`9449`.Hash(text))
        } catch {
            throw .init(.invalidToken, reason: error.reason)
        }
    }

    public var json: IETF.RFC.`8259`.Object {
        .init([(key: Self.member, value: .string(thumbprint.text))])
    }

    public func check(_ thumbprint: IETF.RFC.`9449`.Hash) throws(IETF.RFC.`9449`.Error) {
        guard thumbprint == self.thumbprint else {
            throw .init(.invalidToken, reason: "the proof's key is not the key the token is bound to")
        }
    }
}
