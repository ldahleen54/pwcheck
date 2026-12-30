"""Run with: python3 -m unittest

No test touches the network. Every password in here is a made-up example.
"""
import contextlib
import hashlib
import importlib.util
import io
import pathlib
import re
import sys
import unittest
from importlib.machinery import SourceFileLoader
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.dont_write_bytecode = True  # the script has no .py ending, so keep its cache out of the folder
loader = SourceFileLoader("pwcheck", str(HERE / "pwcheck"))
pwcheck = importlib.util.module_from_spec(importlib.util.spec_from_loader("pwcheck", loader))
loader.exec_module(pwcheck)


def run(password, *args, urlopen=None):
    """Run the whole program with a typed password and return what it prints."""
    if urlopen is None:
        urlopen = mock.Mock(side_effect=AssertionError("unexpected network access"))
    out = io.StringIO()
    with mock.patch.object(sys, "argv", ["pwcheck", *args]), \
         mock.patch("builtins.input", return_value=password), \
         mock.patch("urllib.request.urlopen", urlopen), \
         contextlib.redirect_stdout(out):
        pwcheck.main()
    return out.getvalue()


def hibp(body):
    """A stand-in for the Have I Been Pwned server that answers with body."""
    response = mock.MagicMock()
    response.__enter__.return_value.read.return_value = body.encode()
    return mock.Mock(return_value=response)


class Math(unittest.TestCase):
    def test_rates_scaled_to_real_work_factors(self):
        self.assertEqual(pwcheck.BCRYPT_10_PER_GPU, 9_525)
        self.assertAlmostEqual(pwcheck.BITWARDEN_PER_GPU, 19_517, delta=1)
        self.assertAlmostEqual(pwcheck.BIP39_PER_GPU, 2_070_876, delta=1)
        self.assertAlmostEqual(pwcheck.SEVENZIP_PER_GPU, 94_744, delta=1)

    def test_weakest_column_first(self):
        self.assertEqual([label for label, _ in pwcheck.HASHES],
                         ["MD5", "BIP39 pass", "AES-256", "Bitwarden", "bcrypt 10"])

    def test_rating_follows_the_table(self):
        for bits, expected in ((25, "very weak"), (40, "weak"), (52, "fair"), (70, "strong"), (90, "very strong")):
            self.assertEqual(pwcheck.rating(2**bits), expected, bits)

    def test_time_and_cost(self):
        self.assertEqual(pwcheck.crack_seconds(1000, 10, 5), 20)
        # 1 guess/s for 3600 guesses is one GPU-hour
        self.assertAlmostEqual(pwcheck.rental_usd(3600, 1), pwcheck.USD_PER_GPU_HOUR)


class Formatting(unittest.TestCase):
    def test_words(self):
        for n, expected in ((3.14, "3.1"), (1234, "1,234"), (5.2e12, "5.2 trillion"),
                            (2e8, "200 million"), (1e6, "1 million"), (1e40, "10 duodecillion"),
                            (1e52, "10 sexdecillion"), (1.2e63, "1.2 vigintillion"), (1e70, "1,000+ vigintillion")):
            self.assertEqual(pwcheck.words(n), expected)

    def test_human_time(self):
        for seconds, expected in ((0.5, "instant"), (42, "42 sec"), (90, "1.5 min"),
                                  (7200, "2.0 hours"), (864_000, "10 days"),
                                  (31_557_600 * 2e8, "200 million yrs")):
            self.assertEqual(pwcheck.human_time(seconds), expected)

    def test_human_usd(self):
        self.assertEqual(pwcheck.human_usd(0.2), "< $1")
        self.assertEqual(pwcheck.human_usd(5.2e12), "$5.2 trillion")


class Program(unittest.TestCase):
    def test_password_is_never_printed(self):
        self.assertNotIn("Summer2024!", run("Summer2024!"))

    def test_random_password(self):
        out = run("k9#Tq2vLp8zR")
        self.assertIn("Rating: strong\n\nTime to crack if randomly generated:", out)
        self.assertIn("MD5 (79 bits)", out)
        self.assertNotIn("Password has", out)

    def test_short_accidental_word_is_ignored(self):
        self.assertIn("if randomly generated", run("Vq7#the9!KzXw4$R"))

    def test_short_matches_add_up(self):
        # "OH" and "888" are 5 characters together
        self.assertNotIn("randomly", run("OH888:OyesR;"))

    def test_common_words(self):
        for password in ("Summer2024!", "correct-horse-battery-staple", "dragon", "BlueTiger77"):
            out = run(password)
            self.assertIn("Password has common words", out)
            self.assertNotIn("randomly", out)

    def test_common_pattern(self):
        for password in ("1998-07-23", "abcdefghijk", "zzzzzzzzzzzz"):
            self.assertIn("Password has ", run(password))
            self.assertNotIn("randomly", run(password))

    def test_rating_and_note_stand_above_the_table(self):
        self.assertIn("Rating: very weak\nPassword has common words\n\nTime to crack:\n", run("Summer2024!"))

    def test_always_one_table(self):
        for password in ("k9#Tq2vLp8zR", "Summer2024!", "correct-horse-battery-staple", "1998-07-23"):
            self.assertEqual(run(password).count("Time to crack"), 1)

    def test_very_long_random_password(self):
        import random
        rng = random.Random(1)
        password = "".join(chr(rng.randrange(33, 127)) for _ in range(72))
        self.assertIn("Rating: very strong\n\nTime to crack if randomly generated:", run(password))

    def test_four_words_limit_rating_time_and_cost(self):
        out = run("abacus-marigold-cactus-lantern")
        for expected in ("Rating: fair", "Password has common words", "MD5 (52 bits)",
                         "4.6 hours", "$3.2"):
            self.assertIn(expected, out)

    def test_six_words_with_generator_options(self):
        out = run("Abacus!Marigold!Cactus8!Lantern!Violet!Tulip")
        self.assertIn("Password has common words", out)
        self.assertIn("MD5 (78 bits)", out)

    def test_hyphens_inside_words(self):
        for word in ("drop-down", "felt-tip", "t-shirt", "yo-yo"):
            self.assertEqual(pwcheck.eff_word_count(f"oak-{word}-zebra", pwcheck.load_eff_words()), 3)

    def test_separator_and_digit(self):
        for sep in (" ", "_", "!", "7", "a"):
            self.assertEqual(pwcheck.eff_word_count(sep.join(["Oak7", "Tulip", "Banana"]), pwcheck.load_eff_words()), 3)

    def test_phrase_with_words_off_the_list(self):
        # "horse" and "eats" are not among the 7,776 words, "zzqqxx" is no word at all
        for phrase, bits in (("correct-horse-battery-staple", 52), ("abacus-marigold-zzqqxx-lantern", 52),
                             ("purple horse eats flabbergasted cactus", 65), ("abacus-oak!zebra", 42)):
            out = run(phrase)
            self.assertIn(f"MD5 ({bits} bits)", out)
            self.assertIn("Password has common words", out)

    def test_characters_added_to_a_phrase(self):
        # 10 guesses for each added character: 3.3 bits
        for phrase, bits in (("gravel-pancake-walnut-trombone", 52), ("gravel-pancake-walnut-trombone-7#", 62),
                             ("gravel-pancake-walnut-trombone2024!", 68), ("#7gravel-pancake-walnut-trombone", 58),
                             ("GravelPancakeWalnutTrombone", 52), ("correct-horse-battery-staple!", 55)):
            out = run(phrase)
            self.assertIn(f"MD5 ({bits} bits)", out, phrase)
            self.assertIn("Password has common words", out)

    def test_one_digit_adds_nothing(self):
        # Also in a phrase with "horse", which is not on the EFF list
        words = pwcheck.load_eff_words()
        for phrase in ("gravel-pancake-walnut", "gravel-horse-walnut", "gravel-horse-of-walnut",
                       "Gravel Horse Walnut", "gravel7horse7walnut", "gravel-horse!walnut"):
            expected = pwcheck.phrase_guesses(phrase, words)
            for end in re.finditer(r"(?<=[a-z])(?![a-z])", phrase):
                with_digit = phrase[:end.start()] + "7" + phrase[end.start():]
                self.assertEqual(pwcheck.phrase_guesses(with_digit, words), expected, with_digit)
        self.assertIn("MD5 (39 bits)", run("gravel7-horse-walnut"))

    def test_only_one_digit_is_free(self):
        # The hyphens add nothing wherever the digits are
        words = pwcheck.load_eff_words()
        for phrase, added in (("gravel7-horse7-walnut", 1), ("gravel7-horse-walnut7", 1), ("gravel42-horse-walnut", 2),
                              ("gravel-horse-walnut42", 2), ("gravel7-horse-walnut!", 1), ("7gravel-horse-walnut", 1)):
            self.assertEqual(pwcheck.phrase_guesses(phrase, words), 7776**3 * 10**added, phrase)

    def test_short_words_in_a_phrase_with_words_off_the_list(self):
        words = pwcheck.load_eff_words()
        for phrase, guesses in (("gravel-horse-oak-walnut", 7776**3 * 1000), ("gravel-horse-of-walnut", 7776**3 * 100),
                                ("gravel-pancake-oak-walnut", 7776**4)):
            self.assertEqual(pwcheck.phrase_guesses(phrase, words), guesses, phrase)

    # Mostly words of 1 to 3 letters. The first 3 are famous, the others made up.
    SHORT_WORDS = ("to be or not to be", "i love you so much", "correct horse battery staple", "a cat in a hat",
                   "dog cat pig", "dog cat", "cat hat pig", "my red bus is big", "we go up and up", "the sun is hot",
                   "an owl and a fox", "he ate an egg")

    @staticmethod
    def guesses(password):
        """The guesses behind the table that the whole program prints."""
        with mock.patch.object(pwcheck, "print_table") as table:
            run(password)
        return table.call_args.args[0]

    def test_short_words_are_not_random(self):
        for phrase in self.SHORT_WORDS:
            for password in (phrase, phrase.replace(" ", "-"), phrase.replace(" ", "7"), phrase.title(), phrase.upper(),
                             phrase.replace(" ", "_") + "7", phrase.replace(" ", ". ") + "!", "42 " + phrase):
                out = run(password)
                self.assertNotIn("randomly", out, password)
                self.assertIn("Password has common words", out, password)

    def test_joined_short_words_are_not_random(self):
        for phrase in ("to be or not to be", "i love you so much", "if it is to be", "we are not so old", "dog cat pig"):
            for password in (phrase.replace(" ", ""), phrase.title().replace(" ", "")):
                self.assertNotIn("randomly", run(password), password)

    def test_separators_add_little(self):
        # At most the 33 symbols that can stand between the words
        for phrase in self.SHORT_WORDS + ("let me in", "i want to believe", "may the force be with you"):
            if len(phrase.split()) < 3:
                continue
            joined = self.guesses(phrase.replace(" ", ""))
            for separator in " -_.7":
                self.assertLessEqual(self.guesses(phrase.replace(" ", separator)), joined * 33, phrase)

    def test_wide_separator_counts_once(self):
        words = pwcheck.load_eff_words()
        for phrase in ("to be or not to be", "gravel horse walnut", "gravel pancake walnut"):
            self.assertEqual(pwcheck.phrase_guesses(phrase.replace(" ", " - "), words),
                             pwcheck.phrase_guesses(phrase, words) * 100, phrase)
        self.assertNotIn("randomly", run("to - be - or - not - to - be"))

    def test_short_words_rating(self):
        for password in ("to be or not to be", "to-be-or-not-to-be", "tobeornottobe", "To Be Or Not To Be", "i love you so much"):
            self.assertIn("Rating: weak", run(password), password)
        for password in ("iloveyousomuch", "dog-cat-pig", "dog-cat", "cat7"):
            self.assertIn("Rating: very weak", run(password), password)

    def test_random_passwords_stay_random(self):
        import random
        import string
        rng = random.Random(1)
        for characters, share in ((string.ascii_lowercase, 0.88), (string.ascii_letters + string.digits, 0.95),
                                  (string.ascii_letters + string.digits + string.punctuation, 0.97)):
            passwords = ["".join(rng.choices(characters, k=12)) for _ in range(300)]
            stay = sum("if randomly generated" in run(password) for password in passwords)
            self.assertGreaterEqual(stay / len(passwords), share, characters)

    def test_generator_blocks_keep_their_rating(self):
        self.assertIn("Rating: very strong\n\nTime to crack if randomly generated:", run("hufxyz-kipwob-gubda3"))

    def test_odd_input(self):
        for password in ("-", " ", "a", "7", "é", "---- ----", "é à ü", "İİİ", "ß-ß-ß", "to-bé-or-nöt", "猫 と 犬",
                         "a" * 200, "to be " * 40, "a-" * 100, "\t\t", "x" * 73, "٣٣٣٣"):
            self.assertIn("Rating: ", run(password), password)

    def test_random_blocks_are_no_phrase(self):
        # The first looks like the passwords Apple generates
        words = pwcheck.load_eff_words()
        for password in ("hufxyz-kipwob-gubda3", "aB3-xY9-qQ2-Lm8", "oak-oak"):
            self.assertEqual(pwcheck.phrase_guesses(password, words), 0)

    def test_lower_zxcvbn_estimate_wins(self):
        out = run("oak-oak-oak")
        self.assertIn("Rating: very weak", out)

    def test_full_phrase_checked_past_zxcvbn_limit(self):
        prefix = "abdominal-brilliant-albatross-sprinkler-overthrow-unshackle-eastcoast-resistant-"
        self.assertGreater(len(prefix), 72)
        self.assertIn("MD5 (116 bits)", run(prefix + "oak"))

    def test_longer_than_zxcvbn_accepts(self):
        out = run("k9#Tq2vLp8zR" * 7)
        self.assertIn("Counted on the first 72 of 84 characters", out)
        self.assertNotIn("Counted on the first", run("k9#Tq2vLp8zR" * 6))

    def test_empty_password(self):
        with self.assertRaisesRegex(SystemExit, "empty password"):
            run("")

    def test_cancelled(self):
        with mock.patch.object(sys, "argv", ["pwcheck"]), \
             mock.patch("builtins.input", side_effect=KeyboardInterrupt), \
             self.assertRaisesRegex(SystemExit, "cancelled"):
            pwcheck.main()

    def test_password_as_an_argument_is_refused(self):
        # It would end up in the shell history
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            run("x", "Summer2024!")

    def test_readme_shows_the_real_output(self):
        readme = (HERE / "README.md").read_text()
        self.assertIn(run("Summer2024!").strip(), readme)

    def test_readme_shows_the_real_speeds(self):
        readme = (HERE / "README.md").read_text()
        rows = [line for line in readme.splitlines() if line.startswith("| **")]
        self.assertEqual(len(rows), len(pwcheck.HASHES))
        for row, (label, per_gpu) in zip(rows, pwcheck.HASHES):
            self.assertIn(f"**{label}**", row)
            self.assertIn(f"| {per_gpu:,.0f} |", row)


class Pwned(unittest.TestCase):
    PASSWORD = "Summer2024!"
    DIGEST = hashlib.sha1(PASSWORD.encode()).hexdigest().upper()

    def test_only_the_prefix_is_sent(self):
        urlopen = hibp("")
        run(self.PASSWORD, "--pwned", urlopen=urlopen)
        (request,), _ = urlopen.call_args
        self.assertEqual(request.full_url,
                         "https://api.pwnedpasswords.com/range/" + self.DIGEST[:5])
        self.assertIsNone(request.data)
        self.assertEqual(request.headers, {"Add-padding": "true", "User-agent": "pwcheck"})

    def test_found(self):
        body = f"{'0' * 35}:7\r\n{self.DIGEST[5:]}:1234\r\n"
        self.assertIn("FOUND, seen 1,234x in breach data",
                      run(self.PASSWORD, "--pwned", urlopen=hibp(body)))

    def test_not_found(self):
        self.assertIn("not found in known breaches",
                      run(self.PASSWORD, "--pwned", urlopen=hibp(f"{'0' * 35}:7")))

    def test_padding_rows_do_not_count(self):
        # Have I Been Pwned pads its answers with made-up rows that have a count of 0
        self.assertIn("not found in known breaches",
                      run(self.PASSWORD, "--pwned", urlopen=hibp(f"{self.DIGEST[5:]}:0")))

    def test_offline(self):
        self.assertIn("check failed",
                      run(self.PASSWORD, "--pwned", urlopen=mock.Mock(side_effect=OSError("no network"))))


if __name__ == "__main__":
    unittest.main()
