import ASCII
public import Byte
public import IETF_RFC
import IETF_RFC_4648

extension IETF.RFC.`9449` {

    @frozen public struct Hash: Hashable, Sendable {

        public let digest: [Byte]

        public init(digest: [Byte]) throws(IETF.RFC.`9449`.Error) {
            guard digest.count == Self.length else {
                throw .init(.invalidProof, reason: "a SHA-256 hash has \(Self.length) bytes, found \(digest.count)")
            }
            self.digest = digest
        }
    }
}

extension IETF.RFC.`9449`.Hash {

    public static let length = 32

    public init(_ text: String) throws(IETF.RFC.`9449`.Error) {
        guard let digest = IETF.RFC.`4648`.Base64.URL.decode(text, strictness: .strict) else {
            throw .init(.invalidProof, reason: "'\(text)' is not unpadded Base64URL")
        }
        try self.init(digest: digest)
        guard self.text == text else {
            throw .init(.invalidProof, reason: "'\(text)' is not unpadded Base64URL")
        }
    }

    public var text: String {
        String(ascii: IETF.RFC.`4648`.Base64.URL.encode(digest, padding: .omitted))
    }
}

extension IETF.RFC.`9449`.Hash: CustomStringConvertible {
    public var description: String { text }
}
