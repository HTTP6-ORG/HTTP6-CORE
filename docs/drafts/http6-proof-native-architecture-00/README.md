# HTTP6 Proof-Native Architecture

**Project review draft 00 · 3 December 2026 · Intended Informational status**

This architecture describes how human approval binds to a measured runtime and a specific web or API operation. It covers proof-bearing exchanges over HTTPS, a managed browser workspace, and a proposed native encrypted channel, with engineering milestones for deployment, recovery, and streaming.

| File | Use |
| --- | --- |
| [HTML reading copy](draft-rosario-http6-proof-native-architecture-00.html) | Self-contained browser edition with a project review notice and links to the draft files |
| [Markdown](draft-rosario-http6-proof-native-architecture-00.md) | Editable review copy for reading and line comments on GitHub |
| [RFCXML v3](draft-rosario-http6-proof-native-architecture-00.xml) | Source for the RFC-format rendering |
| [Plain text](draft-rosario-http6-proof-native-architecture-00.txt) | Plain-text Internet-Draft rendering |
| [SHA256SUMS](SHA256SUMS) | Integrity manifest for the five payload files |

## Website

Copy this directory into `public/artifacts/project-drafts/`. The HTML entry point will be `/artifacts/project-drafts/http6-proof-native-architecture-00/draft-rosario-http6-proof-native-architecture-00.html`. Use this item in a project review section of the standards or specifications page.

> **HTTP6 Proof-Native Architecture, revision 00.** This project review draft describes human-admitted runtimes, proof-bearing requests, and the deployment path from HTTPS to a proposed native encrypted channel.

For the source-managed HTTP6.org site, the existing freeze script finds drafts by filename in `01-ietf/` and applies a posted-draft label to revision 00. Exclude this project review edition from that posted-draft sweep before regenerating the website artifact index. The versioned `project-drafts` directory serves this package independently of the posted-draft list.

## GitHub

Place the extracted directory under `docs/drafts/` for source review. The ZIP can also serve as an asset on a documentation pre-release. Use **HTTP6 Proof-Native Architecture, project review draft 00** as the release label.

## Verify

Run the following command from the extracted directory.

```sh
shasum -a 256 -c SHA256SUMS
```

The RFCXML, Markdown, and plain-text files are the validated project draft. The HTML carries the same text with a project review notice. The draft's copyright and code-component notices appear in its RFC-format copies.
