# Stalker Search

A free, open source, zero telemetry, local personal privacy and OSINT scanner built in Rust with a companion extension for Firefox based browsers. Supports **Linux** (tested on **Arch Linux** and **Kali Linux**), **Windows**, and **macOS**.

Stalker Search helps you find what is publicly exposed under your name, email, or phone number (10 digit, 11 digit, and `+91` or country code formats) so you can remove leaked documents, public calendars, profiles, and contact details before a stalker finds them.

Depending on your inputs and search mode, it uses:

- **Web searches:** Targeted Google searches collected through the Firefox companion, plus background searches through DuckDuckGo and optionally a configured SearXNG instance.
- **22 public APIs and feeds:** GitHub, GitLab, Stack Exchange (Stack Overflow), npm, crates.io, Docker Hub, Hacker News (Algolia), Google News RSS, arXiv, OpenAlex, ORCID, Semantic Scholar, Crossref, Internet Archive, Wikipedia, Wikidata, Keybase, Bluesky, DataCite, public Google Calendar feeds, Gravatar, and keys.openpgp.org.

> **Disclaimer:** For defensive privacy awareness and authorized use only (personal self audits, authorized investigations, penetration testing, or security research). Do not use for harassment, stalking, or unauthorized surveillance.

![Stalker Search Interface](docs/preview.jpg)

---

## Supported Browsers

Companion scanning requires **Firefox 140+** or a compatible browser: **LibreWolf**, **Zen Browser**, **Floorp**, **Waterfox**, or **Mullvad Browser**. Background scanning needs no extension.

> **Important: Keep ONLY the browser where you loaded the companion addon open (close other browsers before scanning) so Stalker Search does not open scan tabs in the wrong browser.**

---

## Step 1: Install & Launch

### Linux (Arch, Kali, Fedora, Ubuntu, Debian, Mint)

1. Install Rust and a C linker (uses pure Rust TLS with no OpenSSL development headers required):
   - **Arch Linux**: `sudo pacman -S --needed base-devel rust`
   - **Kali / Ubuntu / Debian / Mint**: `sudo apt update && sudo apt install -y build-essential rustc cargo`
   - **Fedora**: `sudo dnf install -y gcc rust cargo`
2. Clone and run:
   ```bash
   git clone https://github.com/Venky7514/Stalker-Search.git
   cd Stalker-Search
   cargo run --release
   ```
   (If the window does not open automatically, such as when running as `root` on Kali Linux, open **`http://127.0.0.1:7878`** in your browser.)

### Windows (10 / 11)

1. Download **`stalker-search.exe`** and **`stalker-search-companion-1.4.6.zip`** from **[GitHub Releases](https://github.com/Venky7514/Stalker-Search/releases)**.
2. **Unblock the executable:** Right click `stalker-search.exe` -> **Properties** -> check **Unblock** -> **Apply** (or run `Unblock-File .\stalker-search.exe` in PowerShell, or click **More info** -> **Run anyway**), then open `stalker-search.exe`.

### macOS (Apple Silicon & Intel)

1. Install Xcode Command Line Tools and Rust:
   ```bash
   xcode-select --install
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   ```
2. Clone and run:
   ```bash
   git clone https://github.com/Venky7514/Stalker-Search.git
   cd Stalker-Search
   cargo run --release
   ```

---

## Step 2: Add the Companion Extension

Use the companion from the same release or source checkout; older builds cannot authenticate to the updated app. Install the matching signed addon or load a **Temporary Addon**, which is removed when Firefox closes:

- **Direct Install from Mozilla Addons:**

  <a href="https://addons.mozilla.org/en-US/firefox/addon/stalker-search-companion/">
    <img src="https://blog.mozilla.org/addons/files/2020/04/get-the-addon-fx-apr-2020.svg" alt="Get the Addon" height="54">
  </a>

- **Temporary Addon:** Open `about:debugging#/runtime/this-firefox` -> click **Load Temporary Addon...** -> select **`companion_extension/manifest.json`** (Linux) or **`stalker-search-companion-1.4.6.zip`** (Releases).
- **For Incognito Search mode:** Open **`about:addons`** -> click **Stalker Search Companion** -> set **Run in Private Windows** to **`Allow`** (Firefox resets this to "Don't Allow" each time you reload a temporary addon).

---

**Pair once for Google scans.** Open Stalker Search and select **Generate code** → **Copy code**. Paste it into Companion 1.4.6 and select **Save code**. After reinstalling or switching profiles, use **Pair Firefox** → **Replace code** and save the new code. This invalidates the old code for all profiles. Background searches can skip pairing.

## Step 3: Run Your Scan

1. Keep only your companion browser open and launch Stalker Search (`cargo run --release` on Linux, `stalker-search.exe` on Windows, or open **`http://127.0.0.1:7878`**). To run on a custom port instead of `7878`, pass `ui --port <PORT>` (for example `cargo run --release -- ui --port 40152` or `stalker-search.exe ui --port 40152`).
2. Enter any combination of **Name**, **Email / Gmail**, or **Phone Number** (each identifier is searched independently with targeted Google dorks and public APIs):
   - **Country Code Selector**: Choose a preset or **Custom (+...)** to search with and without a country code, or **No CC** for unprefixed formats.
   - **Email & Phone Leak Scopes**: Choose whether to only check if your entered Gmail or phone number is leaked, or also discover all other Gmail addresses or phone numbers associated with the Name.
   - **Context**: Add comma separated context keywords (college, city, or company) to narrow common names.
3. Choose a Search Mode and click **Search Footprint** (use **Stop Search** at any time to halt mid scan and review results collected so far):
   - **Open Google Search (Faster)**: Scans up to 10 Google pages per query, clears scanned URLs from browser history, and closes scan tabs after syncing. You can skip a CAPTCHA or complete it manually.
   - **Incognito Search (Private)**: Uses a Private window without saving local browsing history. It does not make searches anonymous. Background API requests still run outside that window. Close any tab asking you to sign in. Other tabs can continue.
   - **Background APIs Only**: Uses public datasets and background web searches without opening browser tabs or requiring the companion. Provider failures appear as warnings; results may be incomplete.

---

Google opens up to seven queries. The report lists any queries left to background search. Deep verification keeps only matches confirmed on live public pages and skips redirects. Strict context requires a keyword and also accepts exact target emails, phones or explicit usernames.

### Optional: Use SearXNG

DuckDuckGo works by default. To use SearXNG, connect an existing instance or start one locally with [Docker installed and running](https://docs.searxng.org/admin/installation-docker.html):

```sh
docker run -d --name searxng -p 127.0.0.1:8080:8080 -v searxng-config:/etc/searxng -v searxng-data:/var/cache/searxng docker.io/searxng/searxng:latest
```

Open `http://127.0.0.1:8080` and check that a search works. From the Stalker Search project folder, save that address:

```sh
cargo run --release -- config set --engine searxng --url http://127.0.0.1:8080
```

On Windows, use `.\stalker-search.exe config set --engine searxng --url http://127.0.0.1:8080` instead. Use HTTPS for remote instances and omit credentials, query parameters and fragments. Restart Stalker Search, select **Background APIs Only**, and start a scan. No companion or API key is needed. After stopping the container, start it again with `docker start searxng`.

## Privacy & Credits

- **100% Free & Zero Telemetry**: Runs on `127.0.0.1` with no project operated backend or telemetry. Searches send identifiers to external providers (including Google), which may log requests. Browser searches may use existing cookies.
- **Inspiration**: Inspired in part by **[mxrch/GHunt](https://github.com/mxrch/GHunt)** for local browser companion architecture.


Search results stay in memory for one scan. On Unix, the CLI saves reports and settings with owner access only.

## Development checks

The companion keeps its pairing key in extension storage. Ordinary Google tabs are left alone. For `scan --listen` without `--open-google`, open the scan
links printed by the CLI.

Run the local regression checks with:

```sh
cargo test
cargo build
python3 -B -m unittest discover -s tests -v
node --test tests/*.test.cjs
```

The optional `tests/firefox_smoke.py` check requires Firefox, OpenSSL, Selenium,
and its WebDriver driver. Run it after `cargo build` in a Python environment with
Selenium available. It uses a temporary browser profile and local HTTPS search
fixtures; no Google search traffic is forwarded to the internet. It checks
custom port pairing, authenticated controls, scan tab isolation, result delivery,
and connection expiry. Ports used by the local app and bridge must be available.
