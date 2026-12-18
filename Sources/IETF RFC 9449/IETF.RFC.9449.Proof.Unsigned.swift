public import Byte
public import IETF_RFC
public import IETF_RFC_7519

extension IETF.RFC.`9449`.Proof {

    @frozen public struct Unsigned: Hashable, Sendable {

        public let header: IETF.RFC.`9449`.Proof.Header

        public let claims: IETF.RFC.`9449`.Proof.Claims

        let token: IETF.RFC.`7519`.JWT

        public init(
            header: IETF.RFC.`9449`.Proof.Header,
            claims: IETF.RFC.`9449`.Proof.Claims
        ) throws(IETF.RFC.`9449`.Error) {
            self.header = header
            self.claims = claims
            self.token = try Self.token(
                header: IETF.RFC.`9449`.JSON.bytes(header.json),
                payload: IETF.RFC.`9449`.JSON.bytes(claims.json),
                signature: []
            )
        }
    }
}

extension IETF.RFC.`9449`.Proof.Unsigned {

    public var signingInput: [Byte] { token.signingInput }

    public func signed(_ signature: [Byte]) throws(IETF.RFC.`9449`.Error) -> IETF.RFC.`9449`.Proof {
        guard !signature.isEmpty else {
            throw .init(.invalidProof, reason: "the proof has no signature")
        }
        let signed = try Self.token(header: token.header, payload: token.payload, signature: signature)
        return .init(token: signed, header: header, claims: claims)
    }

    static func token(
        header: [Byte],
        payload: [Byte],
        signature: [Byte]
    ) throws(IETF.RFC.`9449`.Error) -> IETF.RFC.`7519`.JWT {
        do throws(IETF.RFC.`7519`.JWT.Error) {
            return try IETF.RFC.`7519`.JWT(header: header, payload: payload, signature: signature)
        } catch {
            throw .init(.invalidProof, reason: "\(error)")
        }
    }
}
