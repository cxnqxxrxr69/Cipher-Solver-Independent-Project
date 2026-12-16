class MorseCodeTranslator:
    """Bidirectional translator between plain text and International or American Morse Code."""

    INTERNATIONAL_MORSE: dict[str, str] = {
        "A": ".-",
        "B": "-...",
        "C": "-.-.",
        "D": "-..",
        "E": ".",
        "F": "..-.",
        "G": "--.",
        "H": "....",
        "I": "..",
        "J": ".---",
        "K": "-.-",
        "L": ".-..",
        "M": "--",
        "N": "-.",
        "O": "---",
        "P": ".--.",
        "Q": "--.-",
        "R": ".-.",
        "S": "...",
        "T": "-",
        "U": "..-",
        "V": "...-",
        "W": ".--",
        "X": "-..-",
        "Y": "-.--",
        "Z": "--..",
        "0": "-----",
        "1": ".----",
        "2": "..---",
        "3": "...--",
        "4": "....-",
        "5": ".....",
        "6": "-....",
        "7": "--...",
        "8": "---..",
        "9": "----.",
        ".": ".-.-.-",
        ",": "--..--",
        "?": "..--..",
        "'": ".----.",
        "!": "-.-.--",
        "/": "-..-.",
        "(": "-.--.",
        ")": "-.--.-",
        "&": ".-...",
        ":": "---...",
        ";": "-.-.-.",
        "=": "-...-",
        "+": ".-.-.",
        "-": "-....-",
        "_": "..--.-",
        '"': ".-..-.",
        "$": "...-..-",
        "@": ".--.-.",
    }

    # American (Railroad) Morse Code.
    # Spaced letters (C, O, R, Y, Z, &) use a single internal space;
    # letters are separated by two spaces ('  ') when encoding/decoding.
    # '⸺' represents the long dash (L), '⸻' represents the extra-long dash (0).
    AMERICAN_MORSE: dict[str, str] = {
        "A": ".-",
        "B": "-...",
        "C": ".. .",
        "D": "-..",
        "E": ".",
        "F": ".-.",
        "G": "--.",
        "H": "....",
        "I": "..",
        "J": "-.-.",
        "K": "-.-",
        "L": "⸺",
        "M": "--",
        "N": "-.",
        "O": ". .",
        "P": ".....",
        "Q": "..-.",
        "R": ". ..",
        "S": "...",
        "T": "-",
        "U": "..-",
        "V": "...-",
        "W": ".--",
        "X": ".-..",
        "Y": ".. ..",
        "Z": "... .",
        "0": "⸻",
        "1": ".--.",
        "2": "..-..",
        "3": "...-.",
        "4": "....-",
        "5": "---",
        "6": "......",
        "7": "--..",
        "8": "-....",
        "9": "-..-",
        ".": "..--..",
        ",": ".-.-",
        "?": "-..-.",
        "!": "---.",
        "&": ". ...",
    }

    REVERSE_INTERNATIONAL: dict[str, str] = {
        code: char for char, code in INTERNATIONAL_MORSE.items()
    }
    REVERSE_AMERICAN: dict[str, str] = {
        code: char for char, code in AMERICAN_MORSE.items()
    }

    VALID_MODES = ("international", "american")

    def __init__(self, mode: str = "international") -> None:
        self.mode = self._validate_mode(mode)

    @classmethod
    def _validate_mode(cls, mode: str) -> str:
        normalized = mode.strip().lower()
        if normalized not in cls.VALID_MODES:
            raise ValueError(
                f"Invalid mode '{mode}'. Choose from: {', '.join(cls.VALID_MODES)}"
            )
        return normalized

    def set_mode(self, mode: str) -> None:
        """Switch between 'international' and 'american' Morse code."""
        self.mode = self._validate_mode(mode)

    def _active_tables(self) -> tuple[dict[str, str], dict[str, str], str]:
        if self.mode == "american":
            return self.AMERICAN_MORSE, self.REVERSE_AMERICAN, "  "
        return self.INTERNATIONAL_MORSE, self.REVERSE_INTERNATIONAL, " "

    def encode(self, text: str) -> str:
        """Convert plain text into Morse code in the active mode."""
        encode_table, _, letter_sep = self._active_tables()
        words = text.upper().split()
        encoded_words = []

        for word in words:
            encoded_chars = [
                encode_table[ch] for ch in word if ch in encode_table
            ]
            if encoded_chars:
                encoded_words.append(letter_sep.join(encoded_chars))

        return " / ".join(encoded_words)

    def decode(self, morse: str) -> str:
        """Convert Morse code back into plain text in the active mode."""
        _, decode_table, letter_sep = self._active_tables()
        if self.mode == "american":
            morse = morse.replace("==", "⸻").replace("=", "⸺")
        words = morse.strip().split("/")
        decoded_words = []

        for word in words:
            stripped_word = word.strip()
            if not stripped_word:
                continue
            codes = stripped_word.split(letter_sep)
            decoded_chars = [
                decode_table.get(code.strip(), "?")
                for code in codes
                if code.strip()
            ]
            decoded_words.append("".join(decoded_chars))

        return " ".join(decoded_words)

    @staticmethod
    def is_morse(text: str) -> bool:
        """Return True if the input looks like Morse code."""
        stripped = text.strip()
        if not stripped:
            return False
        return all(ch in ".-⸺⸻=/ \t\n" for ch in stripped)



def main() -> None:
    translator = MorseCodeTranslator(mode="international")
    print("=== Morse Code Translator ===")
    print("Commands: '/mode' to switch (International/American), 'q' to quit.")
    print("Enter text to encode or Morse code to decode.")

    while True:
        user_input = input(f"\n[{translator.mode.title()}] > ").strip()
        if user_input.lower() in {"q", "quit", "exit"}:
            print("Goodbye!")
            break
        if not user_input:
            continue

        if user_input.lower().startswith("/mode"):
            parts = user_input.split(maxsplit=1)
            if len(parts) == 2:
                try:
                    translator.set_mode(parts[1])
                except ValueError as err:
                    print(err)
                    continue
            else:
                next_mode = (
                    "american"
                    if translator.mode == "international"
                    else "international"
                )
                translator.set_mode(next_mode)
            print(f"Switched to {translator.mode.title()} Morse Code.")
            continue

        if translator.is_morse(user_input):
            print(f"Text:  {translator.decode(user_input)}")
        else:
            print(f"Morse: {translator.encode(user_input)}")


if __name__ == "__main__":
    main()
