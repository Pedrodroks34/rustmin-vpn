# Security policy

## Report a vulnerability

**Do not open a public issue for a vulnerability.**

Use private vulnerability reporting on GitHub: open the **Security** tab of [the repository](https://github.com/Pedrodroks34/rustmin-vpn) and choose **Report a vulnerability**. If you do not see the button, open an issue that only asks for a private contact. Do not include any details of the problem.

A useful report has:

- the version or commit, and the distribution;
- the part of the program: daemon, GUI, CLI, protocol, package;
- the steps and the result, tested only on devices and networks that you control;
- the effect that you expect.

Remove network passwords, device identities, tokens, private keys, names and addresses of other people. Do not attach a complete network capture.

This project makes no promise about the time of an answer.

## Rules for tests

Test only your own devices and your own networks. Do not attack the official Radmin VPN service or its users. A problem in the official products or the official service belongs to Famatech, not to this project.

## Supported versions

Only the newest published version and the current state of the main branch receive corrections.

## Known limits

The security review of this project was internal. The cryptography and the login to the official service had a source review with AI assistance only. No human cryptographer has reviewed them. The [security model](docs/SECURITY.md) lists the assumptions and the other known limits. A report about one of them is welcome if it shows a new effect.
