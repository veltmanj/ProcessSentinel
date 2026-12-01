# Process Sentinel

A native macOS app (SwiftUI) that watches running processes, flags those that are not accounted
for by mainstream, properly signed software, and lets you triage them through a
**whitelist / greylist / blacklist** ledger.

## How it works

```
 every N seconds                 RiskEngine (heuristics)            Ledger (JSON)
┌──────────────┐  ProcessRecord ┌───────────────────────┐ score ┌──────────────────────┐
│ProcessScanner├───────────────►│ signature, location,  ├──────►│ whitelist → safe     │
│ libproc      │                │ network, persistence, │       │ greylist  → review   │
│ Security.fw  │                │ injection, privilege  │       │ blacklist → kill/... │
│ lsof         │                └───────────────────────┘       └──────────────────────┘
└──────────────┘          score ≥ threshold & not yet in a list ──► auto-greylist
```

1. **Scan** – every process is enumerated through `libproc`, with its executable path, parent,
   user, arguments and environment. Its code signature is checked with the Security framework,
   non-Apple binaries are hashed (SHA-256), open sockets are collected with `lsof`, and
   LaunchAgents/Daemons that start it are found.
2. **Score** – `RiskEngine` adds weighted findings (0–100). Network and location heuristics are
   scaled by how much the signer is trusted, so Word or Dropbox listening on a port scores 0, while
   an unsigned binary in a hidden folder doing the same scores high.
3. **Classify** – the process identity (Apple ID, *team ID + bundle ID* for signed code, or the
   SHA-256 for unsigned code) is looked up in the ledger. Unknown processes at or above the
   threshold (default 30) are put on the **greylist** automatically.
4. **Analyze** – the *Analyze* button runs `DeepAnalyzer`: full signature and resource validation,
   a check that the running code still matches its signature, notarization, risky entitlements,
   the quarantine flag and download URL, the parent chain, child processes, files open for
   writing, unsigned third-party libraries, and persistence. It ends with a recommendation.
5. **Verdict**
   - **Mark Safe** → whitelist. Signed apps match on team + bundle ID, so updates stay trusted.
     Unsigned binaries match on their hash, so any change sends them back for review.
   - **Mark Malicious** → blacklist, with optional: kill now, disable launch items, block incoming
     connections in the macOS firewall, and move the binary to a restorable quarantine folder.
     Blacklisted binaries are also matched on hash, so renaming or re-signing doesn't hide them,
     and they are killed whenever they show up (setting *auto-kill*).

### Network traffic

- **Traffic meter.** Every 3 seconds the app reads the kernel's byte counters per process and
  connection (`nettop`, no administrator rights needed). The *Traffic* column shows the current
  upload and download rate; a process's detail view shows totals and its busiest connections.
  A process that keeps uploading (50 KB/s or more on average over the last minute, loopback
  excluded) gets a *Sustained upload* finding.
- **Capture Traffic…** (detail view or context menu) records a process's packets for 10–60
  seconds with `tcpdump` and decodes them. Unencrypted connections (plain HTTP, DNS, simple
  remote shells) are shown as readable text in both directions. For encrypted connections (TLS,
  QUIC, SSH) only the server name, timing and volume are visible; the content cannot be read.
  The process's packets can be saved as a pcap-ng file for Wireshark.

  Recording needs administrator rights. macOS leaves the process label off many outgoing
  packets, so the recording covers all traffic on the Mac for the chosen time; the packets that
  are labelled identify the process's sockets, everything on those sockets is kept, and the
  full recording is deleted immediately afterwards.

### Heuristics

| Area | Examples (weight) |
|---|---|
| Signature | unsigned (35), ad-hoc (28), broken signature (45), non-distribution cert (15), unknown vendor (5) |
| Location | temp dirs (25), hidden directory or file (25/20), `/Users/Shared` (20), Downloads (15) |
| Tampering | binary deleted after launch (40), `DYLD_INSERT_LIBRARIES` (35), Apple process name not signed by Apple (45) |
| Network | shell holding a socket (50), `nc`/`socat` active (30), exposed listener (22), outbound to internet (12), ports used by RATs/IRC/miners (25), sustained upload (20) |
| Other | launchd persistence (15), root without a trusted signature (15), downloaded and unsigned (10) |

The weights are in [RiskEngine.swift](Sources/SentinelCore/RiskEngine.swift), and the
known-vendor team IDs are in [TrustedVendors.swift](Sources/SentinelCore/TrustedVendors.swift).
You can also add vendors in Settings → Trusted Vendors, or from a process's *More* menu.

## Project layout

```
Sources/SentinelCore/     scanning, scoring, ledger, actions (no UI; unit-tested)
Sources/ProcessSentinel/  SwiftUI app
Sources/sentinel/         read-only command-line scanner
Tests/SentinelCoreTests/  Swift Testing suite
scripts/                  bundle.sh (.app, .dmg), release.sh (GitHub release), make-icon.sh (app icon), test.sh
Resources/                AppIcon.icns
```

Data is stored in `~/Library/Application Support/ProcessSentinel/`: `ledger.json`,
`trusted-vendors.json` and `Quarantine/`.

## Build & run (VS Code)

Install the **Swift** extension (recommended automatically). Then use:

- **⇧⌘B** – build · **F5** – debug the app · *Tasks: Run Test Task* – tests
- Tasks: *Run app*, *CLI scan*, *Bundle .app (release)*

From the terminal:

```sh
swift run --build-system native ProcessSentinel     # app
swift run --build-system native sentinel --min 15   # CLI: list risky processes
swift run --build-system native sentinel --analyze <PID>
swift run --build-system native sentinel --traffic 5      # CLI: data sent/received per process over 5 s
swift run --build-system native sentinel --capture <PID> --seconds 15   # CLI: record and decode packets (admin prompt)
./scripts/test.sh
./scripts/bundle.sh && open dist/ProcessSentinel.app
```

> **Command Line Tools notes.** This machine has only the Command Line Tools (no Xcode), which
> makes three workarounds necessary:
> 1. `--build-system native` – the newer default SwiftPM build backend fails with
>    "Unknown error parsing property list" even on an empty package.
> 2. `@ViewState` instead of `@State` – the SDK now implements `@State` as a macro whose plugin
>    ships only with Xcode. `ViewState` is a plain alias for the same property wrapper.
> 3. `scripts/test.sh` adds the Swift Testing framework path.
>
> With Xcode installed you can drop all three.

## Signing & notarization

`scripts/bundle.sh` signs the app ad-hoc by default, which is fine for running it on the Mac
that built it. Two environment variables change that:

| Variable | Effect |
| --- | --- |
| `SIGN_IDENTITY` | Certificate name or hash to sign with (see `security find-identity -v -p codesigning`). A `Developer ID Application: …` identity also gets the hardened runtime and a secure timestamp. |
| `NOTARY_PROFILE` | Name of a `notarytool` keychain profile. Notarizes and staples the app, then packs it into a signed, notarized disk image (app + Applications shortcut) at `dist/ProcessSentinel-<version>.dmg`. Requires a Developer ID identity. |

```sh
# Local use, with a stable identity across rebuilds
SIGN_IDENTITY="Apple Development: Your Name (XXXXXXXXXX)" ./scripts/bundle.sh

# Distribution: signed, notarized and stapled → dist/ProcessSentinel-<version>.dmg
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" NOTARY_PROFILE=<profile> ./scripts/bundle.sh
```

To give the app to other people you need the notarized build; Gatekeeper on other Macs rejects
ad-hoc and Apple Development signatures. One-time setup (paid Apple developer account):

1. Create a **Developer ID Application** certificate at developer.apple.com and add it to your
   keychain. If it does not show up in `security find-identity -v -p codesigning`, install Apple's
   intermediate certificate as well: "Developer ID – G2" from
   <https://www.apple.com/certificateauthority/>.
2. Create an app-specific password at account.apple.com and store it in the keychain under a
   profile name of your choice:

   ```sh
   xcrun notarytool store-credentials <profile> --apple-id <Apple ID email> --team-id <TEAMID>
   ```

### Automatic updates

The bundled app updates itself with [Sparkle](https://sparkle-project.org): *Process Sentinel →
Check for Updates…*, or automatically (Settings → General → Updates). How it fits together:

- The app's `Info.plist` points at `releases/latest/download/appcast.xml` of this repository
  (`SUFeedURL`) and carries a public key (`SUPublicEDKey`). `scripts/bundle.sh` writes both.
- A notarized build also writes `dist/appcast.xml`, describing that version and carrying a
  signature of the disk image made with the matching private key. `scripts/release.sh` uploads
  it next to the image.
- Sparkle installs a download only if that signature and the Developer ID signature check out.

The feed and the downloads must be reachable without logging in, so **updates only work while
the repository (or wherever the releases are hosted) is public**.

To build your own fork: run `.build/artifacts/sparkle/Sparkle/bin/generate_keys --account
ProcessSentinel` once (it stores the private key in your login keychain; back it up with `-x`)
and put the public key it prints in `SPARKLE_PUBLIC_KEY` in `scripts/bundle.sh`. Whoever has
the private key can publish updates the app will accept, so it never goes in the repository.

### Publishing a release

`scripts/release.sh` runs the notarized build and publishes the disk image as a GitHub release
tagged `v<version>`. It needs the [GitHub CLI](https://cli.github.com) (`gh auth login`) and a
clean working tree that is pushed.

1. Bump `VERSION` in `scripts/bundle.sh`, commit and push. (The build number is the commit
   count, so it grows by itself.)
2. Run:

   ```sh
   SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" NOTARY_PROFILE=<profile> ./scripts/release.sh
   ```

## Permissions & limits

- **Visibility.** Without admin rights, macOS shows paths and signatures for all processes,
  but sockets, open files and environment variables only for your own processes. Use
  **Full scan** (toolbar, ⇧⌘R) to run the socket scan once with administrator rights, or run
  the CLI with `sudo`.
- **Blocking.** The macOS Application Firewall only filters *incoming* connections. Outbound
  traffic from blacklisted processes is stopped by killing them (auto-kill). Real per-process
  outbound filtering needs a Network Extension content filter, which requires a paid Apple
  developer account and the matching entitlement. That's a natural next step.
- **Event-driven monitoring.** Polling every N seconds can miss very short-lived processes.
  The Endpoint Security framework would give real-time exec/network events, but it needs an
  Apple-granted entitlement.
- These are heuristics. A score is a prompt to look closer, not a verdict. Clever malware
  can be signed and notarized, so use Analyze and the VirusTotal hash lookup.
