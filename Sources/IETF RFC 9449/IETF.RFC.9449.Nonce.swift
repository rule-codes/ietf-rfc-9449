public import IETF_RFC

extension IETF.RFC.`9449` {

    @frozen public struct Nonce: Hashable, Sendable {

        public let value: String

        public init(_ value: String) throws(IETF.RFC.`9449`.Error) {
            guard !value.isEmpty else {
                throw .init(.invalidProof, reason: "the nonce is empty")
            }
            for byte in value.utf8 {
                switch byte {
                case 0x21, 0x23...0x5B, 0x5D...0x7E:
                    continue

                default:
                    throw .init(.invalidProof, reason: "the nonce holds a character outside NQCHAR")
                }
            }
            self.value = value
        }
    }
}

extension IETF.RFC.`9449`.Nonce: CustomStringConvertible {
    public var description: String { value }
}
