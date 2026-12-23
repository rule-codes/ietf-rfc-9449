public import Byte
public import IETF_RFC
import IETF_RFC_7515
public import IETF_RFC_7519

extension IETF.RFC.`9449`.Proof {

    @frozen public struct Unsigned: Hashable {

        public let header: IETF.RFC.`9449`.Proof.Header

        public let claims: IETF.RFC.`9449`.Proof.Claims

        let token: IETF.RFC.`7519`.JWT

        public init(
            header: IETF.RFC.`9449`.Proof.Header,
            claims: IETF.RFC.`9449`.Proof.Claims
        ) throws(IETF.RFC.`9449`.Error) {
            self.header = header
            self.claims = claims
            let jws: IETF.RFC.`7515`.JWS
            do throws(IETF.RFC.`7515`.Error) {
                jws = try .init(
                    header: .init(
                        algorithm: header.algorithm,
                        key: header.key,
                        type: IETF.RFC.`9449`.Proof.Header.type
                    ),
                    payload: IETF.RFC.`9449`.JSON.bytes(claims.json)
                )
            } catch {
                throw .init(.invalidProof, reason: "\(error)")
            }
            self.token = try Self.token(jws)
        }
    }
}

extension IETF.RFC.`9449`.Proof.Unsigned {

    public var signingInput: [Byte] { token.signingInput }

    public func signed(_ signature: [Byte]) throws(IETF.RFC.`9449`.Error) -> IETF.RFC.`9449`.Proof {
        guard !signature.isEmpty else {
            throw .init(.invalidProof, reason: "the proof has no signature")
        }
        return .init(token: try Self.token(token.jws.signed(signature)), header: header, claims: claims)
    }

    static func token(_ jws: IETF.RFC.`7515`.JWS) throws(IETF.RFC.`9449`.Error) -> IETF.RFC.`7519`.JWT {
        do throws(IETF.RFC.`7519`.JWT.Error) {
            return try .init(jws)
        } catch {
            throw .init(.invalidProof, reason: "\(error)")
        }
    }
}
