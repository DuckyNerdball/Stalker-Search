# Stalker Search

Stalker Search is a free, open source tool for checking your public digital footprint. Find profiles, exposed documents, public calendars and contact details linked to your name, username, email or phone number.

The app runs locally on Linux, Windows and macOS without collecting telemetry. Searches send your details to the providers you use, including Google, which may log requests.

> Only check your own information or data you have permission to review. A matching name alone does not prove a result belongs to you.

![Stalker Search Interface](docs/preview.jpg)

## Download and run

**Windows 10 and 11** · Download [stalker-search.exe](https://github.com/Venky7514/Stalker-Search/releases/download/v1.3.0/stalker-search.exe) and double click it.

**Linux x64** · Download [stalker-search-linux-x86_64](https://github.com/Venky7514/Stalker-Search/releases/download/v1.3.0/stalker-search-linux-x86_64). Open a terminal in the download folder and run these commands. You do not need Rust.

```sh
chmod +x stalker-search-linux-x86_64
./stalker-search-linux-x86_64
```

If the dashboard does not open, visit [127.0.0.1:7878](http://127.0.0.1:7878) while the app is running.

<details>
<summary>Build from source on macOS or Linux</summary>

Use this option on Macs with Apple Silicon or Intel processors or Linux systems that cannot run the binary. The Linux download needs glibc 2.34 or newer.

Install Git, [Rust](https://rustup.rs/) and the build tools for your system.

* macOS `xcode-select --install`
* Arch Linux `sudo pacman -S --needed base-devel`
* Kali, Ubuntu, Debian or Mint `sudo apt install build-essential`
* Fedora `sudo dnf install gcc`

```sh
git clone https://github.com/Venky7514/Stalker-Search.git
cd Stalker-Search
cargo run --release
```

</details>

## Run your first scan

1. Choose **Skip for now** on the setup screen to scan without Firefox.
2. Enter your name, email or phone number. For a common name, add a city, school or company under **Context**.
3. Select **Background APIs Only** and click **Search Footprint**. The app checks public sources and searches the web without opening tabs.
4. Review the matches and warnings. Save your report with **Export Markdown** or **Export JSON**.

Use **Stop Search** to review results collected so far.

<details>
<summary>Scan options and public sources</summary>

* Choose a country code or **No CC** for phone numbers. The app accepts 10 or 11 digits and formats such as `+91`.
* Email and phone settings let you check only the details you entered or find other details linked to your name.
* **Strict Context Match Only** requires a keyword. Exact matches for an email, phone number or username you entered also count.
* Select **Only show matches confirmed on live pages** to leave out results the app cannot verify.

The app uses DuckDuckGo by default. You can also connect SearXNG. Depending on your input, it checks these 22 public APIs and feeds.

GitHub, GitLab, Stack Exchange (Stack Overflow), npm, crates.io, Docker Hub, Hacker News (Algolia), Google News RSS, arXiv, OpenAlex, ORCID, Semantic Scholar, Crossref, Internet Archive, Wikipedia, Wikidata, Keybase, Bluesky, DataCite, public Google Calendar feeds, Gravatar, and keys.openpgp.org.

</details>

## Add Google searches

Install [Stalker Search Companion 1.4.6](https://addons.mozilla.org/en-US/firefox/addon/stalker-search-companion/) in Firefox 140 or newer, or a compatible browser such as LibreWolf, Zen, Floorp, Waterfox or Mullvad Browser.

1. Open **Pair Firefox** in the dashboard. Select **Generate code**, then **Copy code**.
2. Open the companion in a regular Firefox window, paste the private code and select **Save code**.
3. Keep only the browser with the companion open. Select **Open Google Search (Faster)** or **Incognito Search (Private)** and click **Search Footprint**.

Pair once. If you reinstall the extension or switch profiles, select **Pair Firefox** → **Replace code** and save the new code. The old code stops working for all profiles.

For private Google searches, open `about:addons`, select **Stalker Search Companion** and allow **Run in Private Windows**. Private browsing does not make searches anonymous. Background requests still run outside the private window.

The app opens up to seven Google tabs. Select **Skip this tab** if you see a CAPTCHA or close any tab asking you to sign in. Other tabs can finish. The report shows which searches ran in the background.

## Scan from a terminal

Run these commands in the download folder. Replace the example with your own username. The second command saves a Markdown report.

```sh
./stalker-search-linux-x86_64 scan --help
./stalker-search-linux-x86_64 scan --username "your_username" --export report.md
```

In Windows PowerShell, replace `./stalker-search-linux-x86_64` with `.\stalker-search.exe`. From source, use `cargo run --release --`.

You can also use `--name`, `--email` or `--phone`. Use `--export report.json` for JSON. To open the dashboard on another port, use `ui --port 40152` instead of `scan`.

<details>
<summary>Use SearXNG instead of DuckDuckGo</summary>

Use an existing server or start one locally with [Docker](https://docs.searxng.org/admin/installation-docker.html).

```sh
docker run -d --name searxng -p 127.0.0.1:8080:8080 -v searxng-config:/etc/searxng -v searxng-data:/var/cache/searxng docker.io/searxng/searxng:latest
```

Check that a search works at `http://127.0.0.1:8080`, then save the address.

```sh
./stalker-search-linux-x86_64 config set --engine searxng --url http://127.0.0.1:8080
```

Restart Stalker Search and choose **Background APIs Only**. For remote servers, use HTTPS and leave out credentials, query parameters and fragments. Restart a stopped container with `docker start searxng`.

</details>

<details>
<summary>Development and tests</summary>

To load the companion from source, open `about:debugging#/runtime/this-firefox` and select `companion_extension/manifest.json` as a temporary extension. Firefox removes it when you close the browser.

For `scan --listen` without `--open-google`, open the links printed in the terminal in your paired browser.

```sh
cargo test
cargo build
python3 -B -m unittest discover -s tests -v
node --test tests/*.test.cjs
```

The optional `tests/firefox_smoke.py` test needs Firefox, OpenSSL, Selenium and WebDriver. It uses a temporary profile and local test pages. Run it after `cargo build` with the app and bridge ports free.

</details>

## Privacy and credits

Search results stay in memory for one scan. The companion stores the pairing key in Firefox. On Unix, the command line app saves reports and settings with access limited to your user account.

[GHunt](https://github.com/mxrch/GHunt) inspired the local browser companion.
