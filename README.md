# cipher_solver & morse_translator

A modular, standard-library-only CLI tool (`cipher_solver.py` and standalone Windows `cipher_solver.exe`) that searches multi-step encoding and cipher chains using beam search and English/structural scoring[cite: 5].

## Morse Code & Multi-Step Ciphers

If Morse code is part of an encryption or obfuscation chain, `cipher_solver.exe` may have limited standalone value unless Morse decoding/encoding is handled as a preprocessing or postprocessing step—especially if the Morse signal uses custom delimiters, non-standard timing/symbols, or sits outside the cipher stages `cipher_solver.exe` searches.

* **When to use `morse_translator.exe`:** Convert between Morse code and plain text first (or last) when Morse is an outer/inner transport layer, or when you want direct, deterministic Morse translation without beam search over cipher combinations. Supports both International and American Morse.
* **When to use `cipher_solver.exe`:** Run beam search and structural/English scoring on the decoded text (or candidate text stages) when classical ciphers or multi-step encodings are layered alongside or inside the message[cite: 5].

## Quick Start (`cipher_solver.exe`)

Open **Command Prompt** or **PowerShell** in the folder containing `cipher_solver.exe`:

```powershell
.\cipher_solver.exe --demo
