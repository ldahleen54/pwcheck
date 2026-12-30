# pwcheck

Shows how long a password lasts against real GPU cracking hardware, and what cracking it would cost.

Most strength meters call a password "strong" without saying against what. `pwcheck` assumes the attacker already has the hash and works out the time for 5 kinds of hash and 4 sizes of attacker.

## Example

For the password `Summer2024!`:

```
Rating: very weak
Password has common words

Time to crack:
                               MD5 (25 bits)  BIP39 pass (41 bits)     AES-256 (46 bits)   Bitwarden (48 bits)   bcrypt 10 (49 bits)
  1 GPU                              instant                13 sec               4.9 min                24 min                48 min
  8-GPU rig                          instant                 2 sec                36 sec               2.9 min               6.0 min
  100 rented GPUs                    instant               instant                 3 sec                14 sec                29 sec
  10,000 GPUs (state)                instant               instant               instant               instant               instant
  Rental cost                           < $1                  < $1                  < $1                  < $1                  < $1
```

## Install

Needs Python 3.9 or newer and `zxcvbn`:

```bash
pip install zxcvbn
# or, on Arch:
sudo pacman -S python-zxcvbn
```

Keep the bundled word list beside the script. To put both in `~/.local/bin`, run these commands from the checkout.

```bash
install -d ~/.local/bin
install -m 644 eff_large_wordlist.txt ~/.local/bin/eff_large_wordlist.txt
install -m 755 pwcheck ~/.local/bin/pwcheck
```

## Use

```bash
pwcheck            # asks for the password, works offline
pwcheck --pwned    # also looks it up in breach data
```

## What happens to the password

- It is visible while you type it, on purpose. If you are in public your keyboard can be recorded.
- It is typed at a prompt, so it doesn't end up in the shell history. `pwcheck` refuses a password given as an argument.
- Nothing is written to disk.
- Without `--pwned` there is no network access at all.
- With `--pwned`, the first 5 hex characters of its SHA-1 hash go to [Have I Been Pwned](https://haveibeenpwned.com/). For every hash that starts with those 5, the server returns the other 35 characters and a count, and the comparison happens on your machine. The answer is padded, so its size doesn't give the prefix away.

```mermaid
%%{init: {"sequence": {"mirrorActors": false}}}%%
sequenceDiagram
    participant P as pwcheck --pwned
    participant H as Have I Been Pwned
    Note over P: SHA-1 of the password
    P->>H: first 5 hex characters
    H->>P: matching hash endings<br/>with counts, padded
    Note over P: search for the<br/>rest of the hash
```

A password found in breach data is unsafe at any strength, because crackers try leaked passwords first.

## Calculation

```mermaid
%%{init: {"flowchart": {"nodeSpacing": 20}}}%%
flowchart TD
    P[Password] -->|3 or more<br/>separate words| W["Lower of<br/>zxcvbn estimate and<br/>7,776 × 7,776 × ...<br/>each word"]
    P -->|has a word, name,<br/>date or pattern| Z[zxcvbn<br/>estimate]
    P -->|no word<br/>or pattern| R["95 × 95 × 95 × ...<br/>each character"]
    W --> G[Guesses]
    Z --> G
    R --> G
    G --> T["Time to crack<br/>guesses ÷<br/>(hash speed × GPUs)"]
    T -->|time| A[Rating]
    T -->|GPU-hours| C["Rental cost<br/>GPU-hours × $0.70"]
```

The time is for trying every guess. A random password falls after half of that on average.

## The rating

It is read off the table, so the two always agree:

| Rating | Meaning |
|---|---|
| very weak | 1 GPU cracks every column within a day |
| weak | 100 GPUs crack every column within a year |
| fair | 10,000 GPUs crack every column within 100 years |
| strong | the slowest hash holds 100 years against 10,000 GPUs, MD5 doesn't |
| very strong | every column holds 100 years against 10,000 GPUs |

## The columns

The fastest hash, which gives a password the least protection, is on the left. The speeds are for one RTX 5090.

| Column | What the attacker has | Guesses per second | One guess costs |
|---|---|---|---|
| **MD5** | A leaked site database that used MD5, the fastest common hash | 220,600,000,000 | one unsalted MD5 pass (no slowdown at all) |
| **BIP39 pass** | A Bitcoin seed phrase that is protected by a passphrase. The standard fixes the rounds, so this can't be made slower | 2,070,876 | PBKDF2-HMAC-SHA512, 2,048 iterations, salt = "mnemonic" + passphrase |
| **AES-256** | An encrypted `.7z` archive with 7-Zip's default settings | 94,744 | SHA-256 x 524,288 (2^19) to make the AES-256 key |
| **Bitwarden** | A stolen Bitwarden or Vaultwarden database with the default settings | 19,517 | PBKDF2-HMAC-SHA256, 600,000 iterations, salt = account email |
| **bcrypt 10** | A leaked site database that used bcrypt, the most common hash in recent breaches | 9,525 | bcrypt, cost 10 (2^10 = 1,024 key-setup rounds) |

The **bits** next to each name are log2 of the guesses, plus what the slow hash adds compared with MD5. One more bit doubles the work.

You can't see how a site stores passwords, so go by the MD5 column for sites. In the Have I Been Pwned catalogue, 99 breached site databases from September 2021 to September 2026 say how passwords were stored. 34 used bcrypt, 29 used MD5 and 16 used plaintext. A few used more than one.

## Where the numbers come from

- **Speeds:** [Chick3nman's hashcat benchmark](https://gist.github.com/Chick3nman/09bac0775e6393468c2925c1e1363d5c) of one RTX 5090 at stock clocks, hashcat v6.2.6-851. Compared with an RTX 4090, it is 66% faster on bcrypt, 27% on Bitwarden and 34% on MD5. `hashcat -b -m <mode>` measures the same thing on your own GPU. The modes are in the source.
- **Work factors:** every benchmark except MD5 runs with fewer rounds than the real default, so the speeds are scaled to the real number of rounds.
- **Several GPUs:** counted as perfectly linear, which slightly favours the attacker. A [real rig with 8 RTX 4090s](https://gist.github.com/nilsherzig/6dd0eab9f7190f1230f757f09791119d) reaches about 91% of that on MD5.
- **Rental cost:** $0.70 per GPU-hour, about the [median price of a rented RTX 5090](https://getdeploying.com/gpus/nvidia-rtx-5090) in December 2026. More GPUs finish sooner but cost the same in total.
- **Guesses:** [zxcvbn](https://github.com/dropbox/zxcvbn), through its [Python port](https://github.com/dwolfhub/zxcvbn-python). It looks for words, names, dates and keyboard patterns the way crackers do.

## Generated passphrases

For three or more words from [EFF’s Long Wordlist](https://www.eff.org/dice), `pwcheck` uses the lower of zxcvbn’s estimate and 7,776 raised to the word count. The rating, bits, times and rental costs all use that figure. Four random words give at most 52 bits in the MD5 column, six give at most 78. A predictable phrase can score much lower.

Use the same single character between words. The check ignores capitalization and allows one digit at the end of any one word. These options add no extra bits to the word estimate. A word like `drop-down` counts once even when the separator is a hyphen. A phrase with words that aren't on the list, such as `horse`, is counted by its words if most of them are real ones: 7,776 for a word of 4 letters or more, 1,000 for a word of 3, and 10 per letter for a shorter one. Words of 1 to 3 letters count as words too, so `to be or not to be` is a phrase. Every other character added to a phrase multiplies the guesses by 10: `gravel-pancake-walnut-trombone` has 52 bits in the MD5 column, and `gravel-pancake-walnut-trombone-7#` has 62.

zxcvbn knows some phrases better without their spaces. For a phrase with words that aren't on the EFF list, `pwcheck` also takes zxcvbn's estimate of the words run together, times the 33 symbols that can stand between them, if that is lower. `i love you so much` has 32 bits in the MD5 column, and `iloveyousomuch` has 27.

The words have to be separated, by a character or by capitals: `GravelPancakeWalnut` is counted by its words, `gravelpancakewalnut` gets zxcvbn's estimate.

## Limits

- **"If randomly generated" means every character was picked at random.** `pwcheck` prints it when the words, names, dates and keyboard patterns that zxcvbn finds have fewer than 4 characters in total, and the password isn't made mostly of words. It then counts every possible character, 95 for a mix of letters, digits and symbols. A password that a person made up, or a generator with a fixed format such as `hufxyz-kipwob-gubda3`, is weaker than that.
- **Mostly words** means that they fill more than half of the password, or more than 3/4 of its letters if they have at least 5. A word of 2 or 3 letters that stands alone needs only a vowel to count. By chance this is also true of about 1 in 100 random passwords with 8 or 12 characters, which then get a rating that is too low.
- **Famous phrases are rated too high** when zxcvbn doesn't know them. It sees the words of `to be or not to be that is the question`, not the quote, and the rating is "strong". An attacker with a list of quotes finds it at once.
- **Short words run together can look random.** zxcvbn's lists lack words such as `hat` and `bat`, so `hatpigbat` counts as 9 random letters.
- **zxcvbn accepts 72 characters.** For longer passwords zxcvbn sees the first 72 characters. The EFF check still reads the entire phrase.
- **To state the obvious:** plaintext storage, phishing and malware skip the hash. No length helps there. A different password for every site limits the damage to one account.

## Tests

```bash
python3 -m unittest
```

They need `zxcvbn` and no network.

## License

The code uses the [MIT license](LICENSE).

`eff_large_wordlist.txt` is an unmodified copy of the Electronic Frontier Foundation’s [Long Wordlist](https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt), distributed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) per [EFF’s copyright policy](https://www.eff.org/copyright).
