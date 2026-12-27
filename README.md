# SWARMQwallet

The web wallet for [SWARMQuantum](https://github.com/goof313/SWARMQuantum).
Holds SQT, signs transactions with ML-DSA-44 in the browser, and shows what the
network is doing — including how well the last block's swarm actually trained.

No backend. It is a static page that talks to a node over JSON-RPC.

## Use it

Hosted at **https://lifecompute.ai/swarmquantum/wallet/**, part of the
[SWARMQuantum site](https://lifecompute.ai/swarmquantum/). That copy has the same
`app.js` and `vendor/crypto.js` as this repository; only the page around them is
split into separate CSS and JS files so it fits the site's strict content security
policy. Miners can also watch their rigs on the
[mining dashboard](https://lifecompute.ai/swarmquantum/dashboard/).

This repository's `index.html` is still the single-file version, and is what the
release zip contains. The old GitHub Pages address
(`https://goof313.github.io/SWARMQwallet/`) is no longer the main home.

A wallet is worth running yourself, though. Every release ships the exact files
that are served, with checksums, so you can verify and host your own copy.

## Run it locally

```bash
python3 -m http.server 8080
```

Open `http://127.0.0.1:8080`, point the node field at any SWARMQuantum node
(`http://127.0.0.1:19777` by default) and press Connect. Nodes send permissive
CORS headers, so the page reaches them directly.

To serve it publicly, put the files behind any static host or reverse proxy.
The page is plain static files with no build step and no backend.

### Reaching a node from the hosted page

A page served over HTTPS calling a node on `http://127.0.0.1` is a
public-to-private request, so the browser sends a preflight first and Chrome
additionally requires `Access-Control-Allow-Private-Network`. SWARMNode answers
both, so this works — but only against a node new enough to do so. If the
wallet cannot reach your node, update the node before anything else.

## What it does

- Create a key, or open a `.key` file made here or by `swarmqwallet-cli`
- Show your address and balance
- Send SQT, signed in the page
- Show chain height, difficulty, peers, recent blocks, and the energy the last
  block's swarm reached against the gate and the lattice ground state

## Keys

Keys live in memory for the life of the tab and are **never written to browser
storage**. Creating a wallet immediately downloads the key file; that file is
the only copy.

ML-DSA-44 keys are 1 312-byte public and 2 560-byte secret, with no seed phrase
and no derivation path. A key is a file. Lose it and the balance is gone — there
is no recovery.

The format matches `swarmqwallet-cli`, so keys move between the two.

## Why the crypto is vendored

`vendor/crypto.js` is a bundle of `@noble/post-quantum`, `@noble/hashes` and
`@scure/base`, built by `tools/build-vendor.sh`. A wallet should not fetch its
own signing code from a third party at page load, and vendoring means it works
offline. Rebuild it when you bump versions.

## Interoperability

`app.js` mirrors the Rust reference byte for byte: the address derivation
(including the quantum-state commitment), the signing message, and the wire
encoding of a transaction. Both sides implement ML-DSA-44 from FIPS 204, so a
signature made in this page verifies on a node — this is tested, not assumed.

MIT licensed.
