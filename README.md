# caa-swisslock

Mini-project for the HEIG-VD CAA (Cryptography Applied & Advanced) course.

This is an **educational** implementation of a swisslock-style file
encryption tool that combines:

- Authenticated symmetric encryption (AES-256-GCM)
- Argon2id password-based key derivation
- HKDF-SHA-256 key derivation
- Post-quantum key encapsulation (ML-KEM) and signatures (ML-DSA)

## Disclaimer

> **This project is published for academic purposes only.**
>
> The code in this repository simulates the cryptographic core of a
> swisslock in a controlled lab environment. It is **not** designed,
> packaged, or distributed for use against systems you do not own.
>
> Running it against files, machines, or data you are not explicitly
> authorized to encrypt is illegal in most jurisdictions and is **not**
> the intended use of this work. The author declines any responsibility
> for misuse of this code.
>
> No real victim, network propagation, persistence, or evasion mechanism
> is implemented or will be implemented.

## Build

```sh
cd caa-swisslock
cargo build --release
```

## Usage

The first run requires generating the "server" keypair (ML-KEM + ML-DSA),
which acts as the attacker-side keypair in the threat model:

```sh
cargo run -- server-init
```

This creates `server_keys.json`, which is **gitignored** so the secret
keys never leave the local machine.

Subsequent commands (`encrypt`, `unlock-one`, `unlock-all`, `pay`,
`change-password`, `shell`, `crypto-selftest`) are exposed by the CLI;
see `cargo run -- --help`.

## Layout

```
caa-swisslock/
  src/
    cli.rs                  Clap CLI definition
    main.rs                 Entry point
    error.rs                Error type
    password.rs             Password prompts
    fs.rs                   Filesystem helpers
    store.rs                Local encrypted key store
    crypto/                 AEAD, KDF, PQ (KEM/sig/wrap)
    server/                 Server-side keypair management
    commands/               One file per CLI subcommand
report.typ / report.pdf     Lab report (Typst source + render)
```

## License

Coursework — all rights reserved by the author. Not for production use.
