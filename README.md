# Stalker Search

A free, open source, zero telemetry, local personal privacy and OSINT scanner built in Rust with a companion extension for Firefox based browsers. Supports **Linux** (tested on **Arch Linux** and **Kali Linux**), **Windows**, and **macOS**.

Stalker Search helps you find what is publicly exposed under your name, email, or phone number (10 digit, 11 digit, and `+91` or country code formats) so you can remove leaked documents, public calendars, profiles, and contact details before a stalker finds them.

> **Disclaimer:** For defensive privacy awareness and authorized use only (personal self audits, authorized investigations, penetration testing, or security research). Do not use for harassment, stalking, or unauthorized surveillance.

![Stalker Search Interface](docs/preview.jpg)

---

## Supported Browsers

Works only with **Firefox based browsers** (**LibreWolf** is used and recommended by me, along with **Mozilla Firefox**, **Zen Browser**, **Floorp**, **Waterfox**, and **Mullvad Browser**).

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

1. Download **`stalker-search.exe`** and **`stalker-search-companion.zip`** from **[GitHub Releases](https://github.com/Venky7514/Stalker-Search/releases)**.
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

You can install the signed addon from Mozilla or load it as a **Temporary Addon** (Temporary mode is preferred if you only want the extension in memory for one session so it is removed when you close the browser):

- **Direct Install from Mozilla Addons:**

  <a href="https://addons.mozilla.org/en-US/firefox/addon/stalker-search-companion/">
    <img src="https://blog.mozilla.org/addons/files/2020/04/get-the-addon-fx-apr-2020.svg" alt="Get the Addon" height="54">
  </a>

- **Temporary Addon:** Open `about:debugging#/runtime/this-firefox` -> click **Load Temporary Addon...** -> select **`companion_extension/manifest.json`** (Linux) or **`stalker-search-companion.zip`** (Releases).
- **For Incognito Search mode:** Open **`about:addons`** -> click **Stalker Search Companion** -> set **Run in Private Windows** to **`Allow`** (Firefox resets this to "Don't Allow" each time you reload a temporary addon).

---

## Step 3: Run Your Scan

1. Keep only your companion browser open and launch Stalker Search (`cargo run --release` on Linux, `stalker-search.exe` on Windows, or open **`http://127.0.0.1:7878`**). To run on a custom port instead of `7878`, pass `ui --port <PORT>` (for example `cargo run --release -- ui --port 40152` or `stalker-search.exe ui --port 40152`).
2. Enter any combination of **Name**, **Email / Gmail**, or **Phone Number** (each identifier is searched independently with targeted Google dorks and public APIs):
   - **Country Code Selector**: Choose a country code (`+91`, `+1`, `+44`, `+49`, `+61`, etc.) to automatically search both with and without the country code.
   - **Email & Phone Leak Scopes**: Choose whether to only check if your entered Gmail or phone number is leaked, or also discover all other Gmail addresses or phone numbers associated with the Name.
   - **Context**: Add comma separated context keywords (college, city, or company) to narrow common names.
3. Choose a Search Mode and click **Search Footprint** (use **Stop Search** at any time to halt mid scan and review results collected so far):
   - **Open Google Search (Faster)**: Uses your active browser to avoid CAPTCHAs, scans up to 10 Google pages per query, deletes the searched URLs from browser history, and auto closes the tabs once synced.
   - **Incognito Search (Private)**: Opens searches in a Private window so queries are not tied to a Google account or local history (use a **VPN** with this mode to hide lookups from your DNS, ISP, and IP logs). If Google asks to **"Verify you are human"** in the Private tab, complete the check inside that tab and it will finish scanning and auto close the tabs.
   - **Background APIs Only**: Queries 18 public datasets (GitHub, Reddit, News RSS, arXiv, OpenAlex, ORCID, Google Calendar `.ics`, Gravatar, OpenPGP, etc.) without opening browser tabs.

---

## Privacy & Credits

- **100% Free & Zero Telemetry**: Runs on `127.0.0.1` with zero cookies, analytics, or external servers. Use a **VPN** with **Incognito Search** if you want to hide outbound search requests from your DNS and ISP.
- **Inspiration**: Inspired in part by **[mxrch/GHunt](https://github.com/mxrch/GHunt)** for local browser companion architecture and email and calendar pivoting.


## Development checks

When testing changes from source, load `companion_extension/manifest.json` from
that same checkout. Older companion builds cannot authenticate to the updated
local bridge. Scan-tab credentials use the extension's in-memory session storage;
ordinary Google tabs are not collected or closed. For `scan --listen` without
`--open-google`, open the scan links printed by the CLI.

Run the local regression checks with:

```sh
cargo test
cargo build
python3 -B -m unittest discover -s tests -v
node --test tests/companion.test.cjs
```

The optional `tests/firefox_smoke.py` check requires Firefox, OpenSSL, Selenium,
and its WebDriver driver. Run it after `cargo build` in a Python environment with
Selenium available. It uses a temporary browser profile and local HTTPS search
fixtures; no Google search traffic is forwarded to the internet. It checks
custom-port pairing, authenticated controls, scan-tab isolation, result delivery,
and connection expiry. Ports used by the local app and bridge must be available.
