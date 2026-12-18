import ASCII
public import Byte
public import IETF_RFC
public import IETF_RFC_7519

extension IETF.RFC.`9449` {

    @frozen public struct Proof: Hashable, Sendable {

        public let token: IETF.RFC.`7519`.JWT

        public let header: Header

        public let claims: Claims
    }
}

extension IETF.RFC.`9449`.Proof {

    public init(_ text: String) throws(IETF.RFC.`9449`.Error) {
        let token: IETF.RFC.`7519`.JWT
        do throws(IETF.RFC.`7519`.JWT.Error) {
            token = try IETF.RFC.`7519`.JWT(text)
        } catch {
            throw .init(.invalidProof, reason: "\(error)")
        }
        guard !token.signature.isEmpty else {
            throw .init(.invalidProof, reason: "the proof has no signature")
        }
        let header = try Header(json: IETF.RFC.`9449`.JSON.object(token.header, part: "header"))
        let claims = try Claims(json: IETF.RFC.`9449`.JSON.object(token.payload, part: "payload"))
        self.init(token: token, header: header, claims: claims)
    }

    public init(fields: [String]) throws(IETF.RFC.`9449`.Error) {
        guard let field = fields.first else {
            throw .init(.invalidProof, reason: "the request has no \(IETF.RFC.`9449`.Field.proof) field")
        }
        guard fields.count == 1 else {
            throw .init(.invalidProof, reason: "the request has more than one \(IETF.RFC.`9449`.Field.proof) field")
        }
        try self.init(field)
    }

    public var signingInput: [Byte] { token.signingInput }

    public var signature: [Byte] { token.signature }

    public var text: String { token.description }
}

extension IETF.RFC.`9449`.Proof: CustomStringConvertible {
    public var description: String { text }
}
