# ASD URL Checker

A Cloudflare Worker web app for checking domain and host reputation in the AhnLab cloud URL reputation database. Use the Korean-language web interface or call the JSON API directly.

## Features

- Accepts URLs, hostnames, internationalized domain names (IDNs), and IPv4 addresses
- Derives the registrable domain using ICANN and PRIVATE rules from the Public Suffix List
- Displays domain, full-host, and matching path records
- Verifies response integrity with SHA-256 and caches valid responses at the Cloudflare edge for up to their TTL
- Responsive interface with system dark-mode support

## Requirements

- Node.js
- pnpm
- A Cloudflare account and Wrangler deployment permissions (for deployment)

## Local development

Install dependencies:

```sh
pnpm install
```

The repository does not include Wrangler configuration. Create a `wrangler.jsonc` file in the project root and configure the Worker entry point and static asset binding. This file is excluded by `.gitignore`.

```jsonc
{
  "$schema": "node_modules/wrangler/config-schema.json",
  "name": "asd-url-checker",
  "main": "src/index.js",
  "compatibility_date": "2026-12-14",
  "assets": {
    "directory": "./public",
    "binding": "ASSETS"
  }
}
```

Start the local development server:

```sh
pnpm dev
```

Open the local URL printed by Wrangler in your browser.

## Deployment

After configuring `wrangler.jsonc`, authenticate with Cloudflare and deploy:

```sh
pnpm exec wrangler login
pnpm deploy
```

## Using the application

Enter a URL or hostname in the main form and select **Check**. A URL may include a path; the lookup uses its hostname. By default, the registrable domain is derived using the Public Suffix List. To specify it yourself, open **Advanced: specify Domain**. A manually supplied domain must be the same as, or a parent of, the full hostname.

The results include a summary verdict, Domain and FullDomain records, and any path records returned by the service. Result codes are interpreted as follows:

| Code | Meaning |
| --- | --- |
| `1` | Trusted/allowed |
| `2` | Malicious (blocked) |
| `7`, `11`, `12` | Categorized; may be blocked depending on policy |
| `8` | Not blocked; detection reported |
| `0`, `4` | No verdict or not found in the database |
| Other values | Unknown |

## JSON API

```text
GET /api/check?url=<URL-or-hostname>[&domain=<domain>]
```

Example:

```sh
curl --get 'http://localhost:8787/api/check' \
  --data-urlencode 'url=https://www.example.com/path'
```

Successful responses include `query`, `hashOk`, `ttl`, `domain`, `fullDomain`, and `paths`. Invalid input returns HTTP `400`; upstream lookup failures return HTTP `502`. The `domain` parameter is optional and is derived automatically when omitted.

## Project structure

- `src/index.js` — Worker routing, input validation, caching, and API responses
- `src/c62.js` — AhnLab c=62 request construction, response decryption, and parsing
- `src/psl.js` — Public Suffix List processing
- `src/public_suffix_list.dat` — Public Suffix List data
- `public/index.html` — Web interface
