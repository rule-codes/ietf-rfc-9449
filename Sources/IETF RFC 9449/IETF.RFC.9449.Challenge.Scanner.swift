import IETF_RFC

extension IETF.RFC.`9449`.Challenge {

    struct Scanner {

        let text: String

        var index: String.Index

        init(_ text: String) {
            self.text = text
            self.index = text.startIndex
        }
    }
}

extension IETF.RFC.`9449`.Challenge.Scanner {

    var isAtEnd: Bool { index == text.endIndex }

    mutating func skipSpace() {
        while !isAtEnd, text[index] == " " || text[index] == "\t" {
            text.formIndex(after: &index)
        }
    }

    mutating func take(_ character: Character) -> Bool {
        guard !isAtEnd, text[index] == character else { return false }
        text.formIndex(after: &index)
        return true
    }

    mutating func token() -> String {
        let start = index
        while !isAtEnd, Self.isTokenCharacter(text[index]) {
            text.formIndex(after: &index)
        }
        return String(text[start..<index])
    }

    mutating func value() throws(IETF.RFC.`9449`.Error) -> String {
        guard take("\"") else {
            let token = token()
            guard !token.isEmpty else {
                throw .init(.invalidRequest, reason: "the challenge has a parameter without a value")
            }
            return token
        }
        var result = ""
        while !isAtEnd {
            let character = text[index]
            text.formIndex(after: &index)
            switch character {
            case "\"":
                return result

            case "\\":
                guard !isAtEnd else { break }
                result.append(text[index])
                text.formIndex(after: &index)

            default:
                result.append(character)
            }
        }
        throw .init(.invalidRequest, reason: "the challenge has an unterminated quoted string")
    }

    static func isTokenCharacter(_ character: Character) -> Bool {
        guard character.isASCII, let ascii = character.asciiValue, ascii > 0x20, ascii < 0x7F else {
            return false
        }
        return !"\"(),/:;<=>?@[\\]{}".contains(character)
    }
}
