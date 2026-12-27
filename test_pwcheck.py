"""Run with: python3 -m unittest

No test touches the network. Every password in here is a made-up example.
"""
import contextlib
import hashlib
import importlib.util
import io
import pathlib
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

    def test_strongest_column_first(self):
        self.assertEqual([label for label, _ in pwcheck.HASHES],
                         ["bcrypt 10", "Bitwarden", "7-Zip AES", "BIP39 pass", "MD5"])

    def test_rating_follows_the_table(self):
        for bits, expected in ((25, "very weak"), (40, "weak"), (52, "fair"), (70, "strong"), (90, "very strong")):
            self.assertEqual(pwcheck.rating(2**bits)[0], expected, bits)

    def test_time_and_cost(self):
        self.assertEqual(pwcheck.crack_seconds(1000, 10, 5), 20)
        # 1 guess/s for 3600 guesses is one GPU-hour
        self.assertAlmostEqual(pwcheck.rental_usd(3600, 1), pwcheck.USD_PER_GPU_HOUR)


class Formatting(unittest.TestCase):
    def test_words(self):
        for n, expected in ((3.14, "3.1"), (1234, "1,234"), (5.2e12, "5.2 trillion"),
                            (2e8, "200 million"), (1e6, "1 million"), (1e40, "1 with 40 zeros")):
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

    def test_random_password_gets_the_generator_figure(self):
        out = run("k9#Tq2vLp8zR")
        self.assertIn("If it was randomly generated", out)
        self.assertIn("79 bits in the MD5 column (12 characters from a set of 95)", out)

    def test_passphrase_is_counted_in_words(self):
        self.assertIn("As a generated passphrase (4 words from the 7,776-word list): 52 bits",
                      run("correct-horse-battery-staple"))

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
