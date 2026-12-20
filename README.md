<p align="center">
  <img src="docs/logo.png" alt="WOK" width="200">
</p>

<h3 align="center">Post-quantum payments: one application that is both wallet and validator</h3>

<p align="center">
  <a href="https://wok.nikkoid.com/">Website</a> Â·
  <a href="https://wok.nikkoid.com/guide.html">User guide</a> Â·
  <a href="wallet/docs/PROTOCOL.md">Protocol</a> Â·
  <a href="wallet/README.md">Developer notes</a>
</p>

<p align="center">
  <img src="docs/screenshots/portfolio.png" alt="The WOK wallet: balance, transactions and network status" width="900">
</p>

---

WOK is a payments blockchain built in Rust with no elliptic-curve **signatures** anywhere: every
signature is ML-DSA-44 (FIPS 204). The one elliptic-curve operation in the stack is X25519, and it
appears only inside the ML-KEM-768 transport hybrid, so breaking it still leaves the post-quantum
half. The proof layer is a hash-based STARK. The same desktop application holds your keys and, when
you choose, validates the chain and earns fees.

- **Fixed supply.** 1,000,000,000 WOK set at genesis, with no mint function. Fees are recycled to
  the people who secure the chain. They are never burned.
- **Zero-knowledge, zero-retention.** Each closed epoch is proved by a STARK that any node checks in
  milliseconds. Transaction bodies are deleted after 30 days, while headers and state are kept. The
  canonical chain is chosen by the committee's signed checkpoints.
- **Rules in consensus, not in the app.** Daily caps, a 48-hour cool-off on new payees, one-hour
  escrow and a separate recovery key are enforced by every node. Someone who steals your computer
  still cannot raise your limits or rotate your keys.
- **Two-phase BFT, votes by stake.** Every eligible validator sits on the committee, up to 64. A
  block needs prevotes, then precommits, each worth more than two thirds of the committee's stake.
  Fees are capped at 15 % of eligible stake per validator, and equivocation costs half the stake.
- **Native tokens, no smart contracts.** An NFT is a small record in chain state (owner, title,
  description, the BLAKE3 hash of its artwork) moved by eight fixed operations; the artwork stays
  off chain on desktop store nodes and is checked against that hash. Crystalis is the first.

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/stake.png" alt="Staking"><br><b>Staking.</b> Move coins between the hot wallet and the staking wallet. Delegation is non-custodial, and fee rewards can restake automatically.</td>
    <td width="50%"><img src="docs/screenshots/policy.png" alt="Spending policy"><br><b>Spending policy.</b> Trusted payees, daily caps and the cool-off live in consensus state, so only the recovery key can change them.</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/network-prover.png" alt="Network and Z-K prover"><br><b>Network and Z-K prover.</b> Peers, node mode, and the GPU prover that earns 12 % of an epoch's fees for the first valid proof.</td>
    <td width="50%"><img src="docs/screenshots/send.png" alt="Send"><br><b>Send.</b> Optional escrow lets you take a payment back within the first hour. Above the 5 000 WOK threshold, a payment to a payee you have not trusted must go through escrow.</td>
  </tr>
</table>

<sub>The screenshots come from the wallet's built-in demo mode, so every figure in them is made up.</sub>

## What is in this repository

```
wallet/             the Rust workspace and the desktop interface
  crates/wok-core     consensus and wallet primitives: keys, addresses, transactions, state
  crates/wok-net      peer network: post-quantum transport, gossip, BFT, sync
  crates/wok-wallet   the wallet service: vault, payments, policy, staking, embedded node
  node/               wok-node, the headless validator
  src-tauri/          the desktop shell (Tauri 2)
  src/                the interface (TypeScript, no framework)
  genesis/            the main network compiled into every program (empty until the launch)
  zk/                 the epoch prover and its RISC Zero guest
  docs/               protocol, node deployment, epoch proof
Website/            https://wok.nikkoid.com
Documents/          white paper, tokenomics, release model
```

## Download

Installers and the headless `wok-node` are published on
**[wok.nikkoid.com](https://wok.nikkoid.com/)** with SHA-256 checksums. The site lists the platforms
available for the current version.

## Build from source

You need Rust (stable, 1.89 or later) and Node.js 22.

```bash
cd wallet
npm ci
cargo test --workspace --exclude wok-desktop   # the consensus, network and wallet suite
npx tauri build                                 # desktop app and installers
cargo build --release -p wok-node               # headless validator
```

On Linux, the desktop shell also needs the GTK and WebKit headers
(`libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev librsvg2-dev`).

## Status

**The main network has not launched.** Until it does, a release opens a waiting room: you can create a
wallet and see its addresses, and there is no chain and no balance. Developers can run a test network
([node deployment](wallet/docs/NODE-DEPLOYMENT.md)). At launch, the 350 million WOK founder
allocation is delegated across all genesis validators. Their operators cast the votes. A registrar
admits validators until registration opens. Amounts are public in this version, and a memo is public unless sealed to the payee's payment code; privacy is not claimed. See [Known limits](wallet/README.md#known-limits) for the full list.

## License

The wallet application, node and network code are proprietary. The consensus rules are open code: [`wallet/crates/wok-core`](wallet/crates/wok-core) and [`wallet/crates/wok-zk`](wallet/crates/wok-zk) are MIT licensed. See [LICENSE](LICENSE). Â© Nicolas Choukroun, Nikkoid LLC.
