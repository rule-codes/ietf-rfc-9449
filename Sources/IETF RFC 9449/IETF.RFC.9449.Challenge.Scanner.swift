import IETF_RFC

extension IETF.RFC.`9449`.Challenge {

    struct Scanner {

        var rest: Substring.UTF8View

        init(_ text: String) {
            self.rest = text[...].utf8
        }
    }
}

extension IETF.RFC.`9449`.Challenge.Scanner {

    var isAtEnd: Bool { rest.isEmpty }

    mutating func skipSpace() {
        rest = rest.drop { $0 == UInt8(ascii: " ") || $0 == UInt8(ascii: "\t") }
    }

    mutating func take(_ byte: UInt8) -> Bool {
        guard rest.first == byte else { return false }
        rest = rest.dropFirst()
        return true
    }

    mutating func run(while belongs: (UInt8) -> Bool) -> Substring {
        let run = rest.prefix(while: belongs)
        rest = rest.dropFirst(run.count)
        return Substring(run)
    }

    mutating func token() -> String { String(run(while: Self.isTokenByte)) }

    mutating func value() throws(IETF.RFC.`9449`.Error) -> String {
        guard take(UInt8(ascii: "\"")) else {
            let token = token()
            guard !token.isEmpty else {
                throw .init(.invalidRequest, reason: "the challenge has a parameter without a value")
            }
            return token
        }
        var result = ""
        while true {
            result.append(contentsOf: run { !Self.isEscapedByte($0) })
            if take(UInt8(ascii: "\"")) { return result }
            guard take(UInt8(ascii: "\\")) else {
                throw .init(.invalidRequest, reason: "the challenge has an unterminated quoted string")
            }
            if take(UInt8(ascii: "\"")) {
                result.append("\"")
            } else if take(UInt8(ascii: "\\")) {
                result.append("\\")
            }
        }
    }

    static func isEscapedByte(_ byte: UInt8) -> Bool {
        byte == UInt8(ascii: "\"") || byte == UInt8(ascii: "\\")
    }

    static func isTokenByte(_ byte: UInt8) -> Bool {
        guard byte > 0x20, byte < 0x7F else { return false }
        return !"\"(),/:;<=>?@[\\]{}".utf8.contains(byte)
    }
}
