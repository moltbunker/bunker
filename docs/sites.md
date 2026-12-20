# Static website packages

A package is a portable WASM component and its build receipt. Preview it offline, approve its release with your owner key, then open a verified local view of the deployed copies. The Mac app has a [folder picker and preview](../apps/desktop/README.md#pack-and-run-a-static-website).

## Prepare a public folder

Choose the finished output of a static site build. Keep the source tree, server programs, credentials, private configuration, backups and unrelated files elsewhere. The packer checks names and types. It cannot recognize confidential content inside a public HTML, JSON or JavaScript file. Every byte in the package is public to the providers.

```text
dist/
  index.html
  guide/index.html
  assets/main.css
  assets/app.js
  assets/map.png
```

Include the root `index.html`. Use UTF-8 HTML and relative or root-relative URLs. The packer checks local references in HTML without fetching remote resources. CSS references, fragments and URLs constructed by scripts still need a browser check. A directory such as `/guide/` opens its index. An exact filename wins over an extensionless lookup such as `/about` for `about.html`. Unknown routes return 404.

The current profile accepts up to 1,024 files, 63 MiB of file contents and a 192 KiB canonical index. The index must fit even when the file count is below the limit. Paths can have up to 32 segments and 512 bytes. Use regular files without filesystem links. Hidden files, source trees, unsupported file types and known credential filenames are refused. Finder's `.DS_Store` is skipped. See the [accepted paths and file types](../node/internal/site/manifest.go).

## Package and preview

```sh
bunker site pack ./dist --out ./atlas --json
bunker site preview ./atlas
```

Choose a **new folder** outside the website under a directory you control. The CLI reads the tree twice, checks the builds agree, then saves `agent.wasm` and `receipt.json` together. The JSON result includes `pages`, `files`, `bytes` and three lowercase SHA-256 digests named `component`, `receipt` and `manifest`. Keep the pins separately for a later review. Pass `--sha256` with the recorded component digest to detect replacement of the entire unsigned package.

Open the printed address in a browser on the same computer. Stop with Ctrl-C. The preview reads a verified snapshot and needs no running node. Repack into a new directory to see edits. Browser JavaScript runs under a local content security policy that limits resources to the same origin. The Mac app's isolated viewer also disables scripts. Use a disposable browser profile for test content.

## Sign and activate

Use a configured node and a disposable owner. On Mac use the CLI bundled in the installed app. Linux also supports [invited providers](host-list.md) with `--nodes`. With no provider flag, the clones share one machine.

```sh
bunker site deploy ./atlas --name atlas --minutes 30
bunker show atlas
bunker site serve atlas
```

For a pinned deployment supply `--sha256` and `--receipt-sha256` with the saved component and receipt values. Review the release, then approve activation when all three clones pass the `manifest` probe. Packing alone grants no permission to run. Linux accepts `--plan` for unsigned review and `--prepare-only` for the separate approval or funding flow. The standard Linux deployment command accepts the same build with `--input manifest`.

`serve` accepts a name or agent ID. Use `--release` with the release digest to pin the exact deployment. Both local server commands use an ephemeral IPv4 loopback port and print one line containing `url` and `manifest` with `--json`. A parent application can set `--watch-stdin` and close the input pipe to stop the listener. Closing a listener leaves the clones running. Retire a test deployment using `bunker retire atlas` when finished.

## Find the assigned address

`bunker site address atlas --json` returns the assigned URL and release digest. You can also use `bunker show atlas`, `bunker ls --json` or the Mac app’s **Web address** tab. The URL is assigned when the draft is created. Assignment does not publish the site or configure DNS.

The DNS label consists of two words and the full lowercase, unpadded base32 encoding of a SHA-256 digest over the versioned domain separator, owner public key and random agent identity. The [format](../node/internal/site/name.go) is fixed. A restart, spare takeover or handback preserves the address. Deploying a new agent creates a new identity even with identical files. Treat the address as public. Never put a login, wallet or private data on this domain.

## What the reader verifies

1. The [assembler](../node/internal/sitebuild/component.go) binds the fixed [WASM reader](../node/internal/sitebuild/template/site.wat) to a canonical sorted manifest and a passive file segment. The component goes through normal artifact storage and replication. Executable bytes, data framing and per-file hashes are rechecked before a daemon prepares the release.
2. The signed release pins the component, its pieces, the receipt and the expected SHA-256 of the `site` route's `manifest` reply. The CLI verifies that reply against the active release returned by the authenticated local daemon.
3. The reader sends bounded public range requests to the clones. Each answer must identify the pinned activation and a provider or spare authorized for its slot. File data travels in chunks of at most 128 KiB. No complete source directory is needed after activation.
4. The [HTTP handler](../node/internal/site/http.go) validates all touched chunks and the whole digest for full reads before sending a successful response. Large bodies use temporary scratch space. It supports GET, HEAD, conditional ETags and single byte ranges. Live requests check the deployment even when a cached result would otherwise suffice. A stopped or retired deployment cannot be read from a stale manifest.

This flow serves static content. It does not run a backend, execute a package manager, proxy arbitrary URLs or expose a local development port. The [Docker exercise](../tests/docker/README.md#test-a-website-package) covers provider loss, spare takeover, handback and restart.
