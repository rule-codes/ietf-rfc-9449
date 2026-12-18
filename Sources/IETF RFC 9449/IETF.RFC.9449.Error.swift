public import IETF_RFC

extension IETF.RFC.`9449` {

    @frozen public struct Error: Swift.Error, Hashable, Sendable {

        public let code: IETF.RFC.`9449`.Code

        public let reason: String

        public init(_ code: IETF.RFC.`9449`.Code, reason: String) {
            self.code = code
            self.reason = reason
        }
    }
}

extension IETF.RFC.`9449`.Error: CustomStringConvertible {
    public var description: String { "\(code.rawValue): \(reason)" }
}
