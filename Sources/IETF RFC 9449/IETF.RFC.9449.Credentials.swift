public import IETF_RFC

extension IETF.RFC.`9449` {

    @frozen public struct Credentials: Hashable, Sendable {

        public let token: String

        public init(token: String) throws(IETF.RFC.`9449`.Error) {
            guard Self.isToken(token) else {
                throw .init(.invalidRequest, reason: "'\(token)' is not a token68")
            }
            self.token = token
        }
    }
}

extension IETF.RFC.`9449`.Credentials {

    public static let scheme = "DPoP"

    public init(field: String) throws(IETF.RFC.`9449`.Error) {
        let trimmed = field.trimmingPrefix(while: \.isWhitespace)
        guard let space = trimmed.firstIndex(of: " "),
            trimmed[..<space].lowercased() == Self.scheme.lowercased()
        else {
            throw .init(.invalidRequest, reason: "the credentials do not use the \(Self.scheme) scheme")
        }
        let token = trimmed[space...].trimmingPrefix(while: { $0 == " " })
        let end = token.lastIndex { !$0.isWhitespace }.map(token.index(after:)) ?? token.startIndex
        try self.init(token: String(token[..<end]))
    }

    public var field: String { "\(Self.scheme) \(token)" }

    static func isToken(_ token: String) -> Bool {
        let body = token.utf8.prefix(while: Self.isTokenByte)
        guard !body.isEmpty else { return false }
        return token.utf8.dropFirst(body.count).allSatisfy { $0 == UInt8(ascii: "=") }
    }

    static func isTokenByte(_ byte: UInt8) -> Bool {
        switch byte {
        case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"),
            UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "-"), UInt8(ascii: "."),
            UInt8(ascii: "_"), UInt8(ascii: "~"), UInt8(ascii: "+"), UInt8(ascii: "/"):
            true

        default:
            false
        }
    }
}

extension IETF.RFC.`9449`.Credentials: CustomStringConvertible {
    public var description: String { field }
}
