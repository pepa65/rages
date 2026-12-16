# rages 0.2.0
**Encrypt whole files with 'age' and structured secrets**

* Repo: <https://github.com/pepa65/rages>
* Using the `age` backend from [rops](https://github.com/gibbz00/rops)

## Usage
```
$ rages help
rages 0.2.0 - Encrypt whole files with 'age' and structured secrets
Usage: rages <COMMAND>
Commands:
  keygen   Create (identity) private key file and print (recipient) public key
  encrypt  Encrypt raw bytes or a structured document
  decrypt  Authenticate and decrypt before emitting plaintext
  help     Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version

$ rages help keygen
Create (identity) private key file and print (recipient) public key

Usage: rages keygen [OPTIONS] <PRIV_KEY>

Arguments:
  <PRIV_KEY>  

Options:
  -c, --classic  Generate an X25519 key instead of a hybrid PQ key
  -h, --help     Print help

$ rages help encrypt
Encrypt raw bytes or a structured document

Usage: rages encrypt [OPTIONS] <PUB_KEY>...

Arguments:
  <PUB_KEY>...  One or more age public keys (recipients) or paths to public keys

Options:
  -f, --format <FORMAT>  [default: age] [possible values: age, yaml, json, toml]
  -h, --help             Print help

$ rages help decrypt
Authenticate and decrypt before emitting plaintext

Usage: rages decrypt [OPTIONS] <PRIV_KEY>

Arguments:
  <PRIV_KEY>  Path to the age private key (identity)

Options:
  -f, --format <FORMAT>  [default: age] [possible values: age, yaml, json, toml]
  -h, --help             Print help
```

In `age` terminology, the PUB_KEY (Public Key) is called the Recipient, and the PRIV_KEY (Private Key) the Identity.
Generate those with: `rages keygen priv.key >pub.key`

## Example
```sh
umask 077
rages keygen "$HOME/secret.key" >key.pub
rages encrypt key.pub <data.bin >data.bin.age
rages decrypt "$HOME/secret.key" <data.bin.age >recovered.bin
rages encrypt -f yaml key.pub <config.yaml >config.enc.yaml
rages decrypt -f yaml "$HOME/secret.key" <config.enc.yaml >recovered.yaml
```

Pass public keys or file paths, separated by spaces. Each file can contain one public key per line. Blank lines and lines starting with `#` are ignored. Use `-f json` / `-f yaml` / `-f toml` for structured maps.
Field names and structure stay visible and formatting may change.
Raw age mode is the default. Identity files may contain both hybrid and classic native age keys.
Keep private keys outside source control. Use separate input and output paths.
Shell redirection truncates output before authentication. Decryption can print directly to the terminal.
Redirect binary plaintext to a file. Encryption requires a file or pipe.
This prototype buffers entire files in RAM. Structured decryption
uses only the supplied identities, scoped to the current thread. It does not
set process environment variables or invoke external commands.

## Key types
`rages keygen key.txt` defaults to hybrid ML-KEM-768 + X25519.
Use `rages keygen --classic classic.txt` for older clients that only support the depreciated X25519.
Encryption selects the key type from each recipient. All recipients of one
file must use the same type, since access through a classic key would remove
post-quantum protection. Decryption selects a matching key automatically.

YAML and JSON include SOPS metadata with compatibility version
`3.13.3+rages`. TOML is a rages extension.

## Development
Run `cargo test --locked` for unit and SOPS fixture tests and
`cargo audit --deny warnings` for the lockfile. After installing rages,
run `bash smoke.sh` with the Go age CLI on PATH to verify interoperability.

Run `TEST_PQ_AGE=1 TEST_SOPS=1 bash smoke.sh` for both directions with
Go age 1.4.0 and SOPS 3.13.3. The default smoke test works with older
Go age releases by limiting external age checks to classic keys.

Cargo fetches a pinned upstream cargo-i18n commit for i18n-config to avoid
basic-toml until the fix is released. A fresh build needs GitHub access.
This project has not had an independent security review.
