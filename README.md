<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/brand/handsal-lockup-dark.svg">
    <img src=".github/brand/handsal-lockup-light.svg" alt="handsal" width="480">
  </picture>
</h1>

handsal signs human approvals with a hardware-bound P-256 key. Every signature needs a fresh biometric check (Touch ID on a Mac), so software alone cannot produce one.

[![Release](https://img.shields.io/github/v/release/Daily-Nerd/handsal?style=flat-square)](https://github.com/Daily-Nerd/handsal/releases/latest)
[![macOS](https://img.shields.io/github/actions/workflow/status/Daily-Nerd/handsal/macos.yml?branch=main&style=flat-square&label=macOS)](https://github.com/Daily-Nerd/handsal/actions/workflows/macos.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square)](LICENSE)

[Why](#why) • [How it fits together](#how-it-fits-together) • [Platforms](#platforms) • [Install](#install) • [Use](#use) • [Guarantees](#guarantees) • [Repository map](#repository-map)

## Why

Plenty of systems record that a person approved something, usually as a string like `human` in a file. Anything with file access can write that string. Signing with a GPG key or a GitHub token does not fix it either, because automated agents run with those keys too. Those signatures show which key was used, not that someone was actually there.

handsal closes that gap. The key lives in hardware (the Secure Enclave on a Mac) and each use requires a biometric check. No program on the machine, including the one asking for the approval, can sign on its own.

A handsal is an Old Norse handshake that sealed a deal in front of witnesses. The witnesses here are other people and programs that check the result later. [vitni](https://github.com/Daily-Nerd/vitni) verifies, handsal signs.

> [!IMPORTANT]
> The approval screen is not a trust boundary. A single touch may end up signing bytes an attacker chose, and what the screen showed is no proof of what was signed (RN-11). So one approval from one person is never enough. Every change to who holds keys needs at least two distinct people, and each rule must keep a spare person beyond its quorum, so an organization starts with at least three members (GP-02).

## How it fits together

The spec comes first. The signers and the checker are built against the conformance vectors, not the other way around.

| Piece | What it does |
|---|---|
| `handsal-sign` | The signer. Creates the hardware key, shows the approval prompt, signs. The prompt text is built from the payload; the caller never supplies it. |
| `handsal-check` | The production checker. Decides whether an act is valid for an organization, folds the chain of acts, and answers from a pinned trust anchor. |
| `handsal-ceremony` | Enrolls an organization and writes its pin, through `handsal-pin` (SG-12). |
| `handsal-pin` | The pin helper, run through `sudo` at a fixed path. |
| `handsal-link` | Links a new device with a one-time code shown as a QR code (SG-09). |
| `handsal-check-server` | A checker build for Linux automation hosts. It holds no pin and decides nothing about any person (CF-10). |
| `vitni-verify` | The ES256 verifier from [vitni](https://github.com/Daily-Nerd/vitni), shipped next to the checker. |

All of them are installed at fixed administrator paths and call each other only by absolute path (SG-14, SG-15).

## Platforms

| Platform | State |
|---|---|
| macOS, Apple silicon | Released. Signer, checker, ceremony, pin helper and linking tool. Needs Touch ID. |
| Linux, amd64 | Released as a server build only: `admit`, `pool`, `compact` and `agree-points`. No signer, no pin. |
| macOS, Intel | No binaries. The release builds are Apple silicon only. |
| Windows | Not shipped. See the note below. |

> [!WARNING]
> Windows is not supported yet. The tree holds a Rust signer, and CI builds and tests it on Windows, but no release carries it. The Windows key class depends on a hardware check that has not passed: whether an app can require fingerprint or face and refuse the PIN. Until it does, the key registry holds no Windows class (KC-02), and a genesis that lists one is refused. The check is a script in [spikes/windows-hello](spikes/windows-hello).

## Install

Follow the release notes of the [latest release](https://github.com/Daily-Nerd/handsal/releases/latest). They carry the SHA-256 value of every file. The installer compares each file with those values before anything privileged runs, and any mismatch aborts. In the steps below, `TAG` is the tag of that release.

Read the values on a second device, not on the machine you install on. If you download with Safari, turn off "Open safe files after downloading" first. It unpacks `.tar.gz` files, which changes their hash.

**macOS, Apple silicon.** From a clone of this repository at the release tag:

```sh
gh release download TAG --repo Daily-Nerd/handsal --dir artifacts
# put the macOS hash block of the release notes in a file, then:
sh tools/install/install-macos.sh artifacts published-hashes.txt
```

Everything lands in `/Library/Application Support/handsal/bin`. The binaries carry an ad-hoc signature.

**Linux, amd64 server build.** Extract `handsal-TAG-linux-amd64.tar` into an empty directory, then run as root:

```sh
sh tools/install/install-linux-server.sh ARTIFACT_DIR SHA256SUMS
```

It installs under `/opt/handsal` and needs glibc 2.17 or newer. `SHA256SUMS` is the hash list published with the release.

The builds are reproducible: two builds of one commit in different directories give byte-identical files, and the Swift toolchain is pinned. The release notes say how the published values were produced.

## Use

On a Mac, check that the signer is installed and see which editions it implements:

```sh
"/Library/Application Support/handsal/bin/handsal-sign" version
```

The signer commands are `version`, `keygen`, `pubkey`, `emit`, `render`, `sign` and `agree` (SG-01). Each reads at most one JSON object on stdin. The checker is called the same way and writes one line of canonical JSON:

```sh
handsal-check <command> < input.json
```

The production checker has these commands (CF-08, with inputs and outputs in CF-03):

| Command | Answers |
|---|---|
| `check-act` | May this act be acted on now? |
| `recheck-act` | Is a stored act still genuine? The time-free part of `check-act`. |
| `check-person` | Did a key from a set you supply decide these words, for one person who belongs to no organization? |
| `fold` | The state of an organization, computed from its acts. |
| `render` | The text a signer shows for a payload. |
| `subset` | Whether bytes are in the canonical subset, and their canonical form. |
| `kid` | The key id of a public key. |
| `genesis-check` | Whether a genesis lineage is valid, and the pin it would write. |
| `genesis-aids` | What the ceremony shows about the previous epoch of a genesis change. |
| `enrolled` | Whether a device is enrolled under this machine's pin. |
| `head` | Which head a new act should name. |
| `person-points` | Which key-agreement points of one person a host may seal to on this machine now, and under which view of the chain (CF-17). |
| `place` | Where an id stands in the view of the chain this machine holds (on the chain, in an earlier epoch, on a branch that lost, or unknown), and under which view (CF-18). |
| `local-keys` | Which `{device_kid, org}` pairs this machine can give to `enrolled`: the key the installed signer holds, for every organization that has a pin here (CF-19). |
| `sync` | Loads the per-machine store that the other commands read. |
| `version` | The build and the editions it implements. |

The conformance build and the server build have their own tables (CF-08, CF-10). The conformance build takes `pin` and `now` as input data and is never installed at an administrator path.

## Guarantees

- Only a hardware-bound P-256 key from a class the spec lists counts as proof that a human was present. A machine without one is treated as unproven, never as approved (KC-01).
- The private key never leaves the chip.
- One fresh biometric check per signature. A caller cannot hand in an authentication context to skip it (SG-05).
- Fail closed. A missing key, a denied touch or a stale key registry means refusal, never a silent skip.
- Repositories hold key ids only, never key material (SG-03).

## Editions

The profile is versioned in editions. This repository implements `edition-1` to `edition-5`, and `edition-5` is the current one. [profiles/catalog.json](profiles/catalog.json) lists each edition with its profile hashes and the tag that froze it. The wire format is the same in every edition (GP-23). An organization moves to a newer edition by a genesis change and a re-pin on each machine (GP-24).

## Repository map

| Path | Holds |
|---|---|
| [spec/](spec) | The profile: [profile.md](spec/profile.md), [profile-checks.md](spec/profile-checks.md), [profile-display.md](spec/profile-display.md), [profile-interfaces.md](spec/profile-interfaces.md), [profile-part3.md](spec/profile-part3.md) and [profile-tests.md](spec/profile-tests.md), six files of one text |
| [profiles/](profiles) | The catalog and the frozen files of each edition |
| [conformance/](conformance) | The vectors, the harness (`run.py`) and the [command contract](conformance/CONTRACT.md) |
| [checker/python/](checker/python) | The reference checker, in three builds of one core |
| [signer/apple/](signer/apple) | The macOS signer, ceremony, pin helper and linking tool, in Swift |
| [signer/windows/](signer/windows) | The Windows signer, in Rust. Built and tested, not released. |
| [tools/](tools) | The installers, the release scripts and the repository tests |
| [spikes/windows-hello/](spikes/windows-hello) | The hardware check that decides the Windows key class |

To run the checker's own tests:

```sh
uv run --project checker/python python -I -m unittest discover -s checker/python/tests -t checker/python
```

CI runs on macOS, Linux and Windows; see [.github/workflows](.github/workflows).
