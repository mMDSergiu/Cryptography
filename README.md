# Cryptography – Laboratory works 1–6

Sergiu Cătănoi, group FAF-242.
The study and presentation guide is on the Desktop: `Crypto_Study_Guide.pdf`.

| Lab | Topic | Folder | Run | Report |
|---|---|---|---|---|
| 1 | Caesar cipher (one key / with permutation) | `Lab1` | `python caesar.py` | `Raport_Lab1_Cifrul_Cezar.docx` |
| 2 | Frequency analysis | `Lab2` | done on the Crypto Corner site | `Raport_Lab2_Criptanaliza.docx` |
| 3 | Playfair cipher, Romanian alphabet (task 3.1) | `Lab3` | `python playfair.py` | `Report_Lab3_Playfair.docx` |
| 4 | DES – task 2.1: compute K+ | `Lab4` | `python des_kplus.py` | `Report_Lab4_DES.docx` |
| 5 | PKI with OpenSSL (CA, issue, sign, verify, revoke) | `Lab5_PKI` | `./demo.sh` (Git Bash) | `Report_Lab5_PKI.docx` |
| 6 | Hash functions and signatures: RSA + MD5, ElGamal + MD4 | `Lab6` | `python signatures.py` | `Report_Lab6_Hash_Signatures.docx` |

## Requirements

* Python 3.8+ (no extra packages needed).
* Lab 5: Git Bash with OpenSSL (comes with Git for Windows). From PowerShell:
  `& "C:\Program Files\Git\bin\bash.exe" demo.sh`

## Notes

* **Lab 4** – `des_full_demo.py` (extra) encrypts one whole block with all 16 rounds, to answer questions about
  the whole algorithm. Textbook check: key `133457799BBCDFF1`, message `0123456789ABCDEF` → `85E813540F0AB405`.
* **Lab 5** – `./pki.sh` without arguments shows all commands. `demo.sh` deletes the `pki/` folder and runs
  the whole scenario again from zero.
* **Lab 6** – every run of `signatures.py` generates new random keys. The numbers in the report are in
  `output.txt`. Running with `--save` overwrites `output.txt` and the Wolfram file, so do that only if you also
  rebuild the report.
* **Wolfram** – the lab sheet asks for Wolfram Alpha / Mathematica. `lab6_wolfram.wl` contains the same steps with
  the same numbers as the report. Paste it into a notebook at wolframcloud.com (free) and press Shift+Enter.
* The reports contain the placeholder `[link GitHub]` – replace it with your repository link before submitting.
