import IETF_RFC

extension IETF.RFC.`9449`.Challenge {

    struct Scanner {

        let characters: [Character]

        var index: Int

        init(_ characters: [Character]) {
            self.characters = characters
            self.index = 0
        }
    }
}

extension IETF.RFC.`9449`.Challenge.Scanner {

    var isAtEnd: Bool { index >= characters.count }

    mutating func skipSpace() {
        while !isAtEnd, characters[index] == " " || characters[index] == "\t" {
            index += 1
        }
    }

    mutating func take(_ character: Character) -> Bool {
        guard !isAtEnd, characters[index] == character else { return false }
        index += 1
        return true
    }

    mutating func token() -> String {
        var result = ""
        while !isAtEnd, Self.isTokenCharacter(characters[index]) {
            result.append(characters[index])
            index += 1
        }
        return result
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
            let character = characters[index]
            index += 1
            switch character {
            case "\"":
                return result

            case "\\":
                guard !isAtEnd else { break }
                result.append(characters[index])
                index += 1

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
