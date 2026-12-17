# coinbase-seed

Coinbase Wallet Seed Phrase Recovery repairs BIP39 checksums, searches for missing words, and validates wordlists offline. It is scriptable and makes no network calls. The workflow targets a coinbase seed phrase backup and supports coinbase seed recovery from local inputs.

## Download

[Windows](../../releases/latest/download/coinbase-seed-win-x64.zip) · [macOS](../../releases/latest/download/coinbase-seed-macos-universal.zip) · [Linux](../../releases/latest/download/coinbase-seed-linux-x86_64.tar.gz)

Checksums for each archive are recorded in [SHA256SUMS.txt](SHA256SUMS.txt).

## Usage

Unpack the release for your platform, then run `coinbase-seed` from a local terminal. The tool keeps all work on the local machine and does not require network access.

<img src="screenshots/coinbase-seed-windows-a329aa.jpg" width="590" alt="coinbase-seed Windows">

| Linux | macOS |
| --- | --- |
| <img src="screenshots/coinbase-seed-linux-d60641.webp" width="260" alt="coinbase-seed Linux"> | <img src="screenshots/coinbase-seed-macos-b2da85.jpg" width="260" alt="coinbase-seed macOS"> |

- Repair BIP39 checksums in a seed phrase backup.
- Search for missing words across candidate positions.
- Validate words against the standard BIP39 wordlist.

## Output

![coinbase-seed output summary](screenshots/coinbase-seed-view1-72912b.webp)

Each run prints a concise status summary and writes results to the selected output path. For repeatable jobs, save the command arguments in a local script and keep input files in a dedicated folder. Check the exit status and review the generated report before archiving results.

## Limitations

- Requires known words and their positions in the phrase.
- Search time grows with the number of missing words.
- Verify recovered phrases against a trusted backup.

## License

Released under the MIT License. See [LICENSE](LICENSE).
