# Contributing

Thank you for your interest in Rustmin VPN. This project follows a [code of conduct](CODE_OF_CONDUCT.md).

## Before you start

- For a bug or an idea, search the existing issues first. Then use the form that fits.
- For a large change, open an issue before you write the code.
- For a vulnerability, follow the [security policy](SECURITY.md). Do not open an issue or a pull request with details.

## Set up

[Development](docs/DEVELOPMENT.md) explains the requirements, the build and the test groups. [Architecture](docs/ARCHITECTURE.md) explains the parts of the program. `AGENTS.md` has the engineering rules. They apply to people and to AI tools.

## Rules that matter most

- **Evidence.** Do not add a protocol detail without evidence. Mark each statement as confirmed, probable or unknown.
- **Original work.** Do not copy code from other clients or from the official program. Do not add proprietary files.
- **Security.** Do not weaken an [invariant](docs/SECURITY.md#invariants). Do not write new cryptography.
- **Secrets.** Do not include network names or passwords, identities, tokens, private keys, captures, or addresses of people's devices.
- **Tests.** Never test against networks or devices without permission. Never send hostile input to the official service.
- **Compatibility.** Existing configuration and identity files must keep working.

## Pull requests

1. Make one change for each pull request. Keep moves and renames apart from changes of behaviour.
2. Add a regression test for a bug fix.
3. Run the checks:

   ```sh
   scripts/check.sh
   scripts/test-network.sh
   ```

4. Update the documents and [CHANGELOG.md](CHANGELOG.md) if users will notice the change.
5. Fill in the template. Say which tests you ran, and which ones were skipped.

If you used an AI tool, you are still responsible for the change. Read it, understand it and test it.

## Licence

The project uses GPL-3.0-only. By sending a contribution you agree that it is distributed under this licence. Send only work that you have the right to share.
