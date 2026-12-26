# ua-install

The program UseAlibi for Windows and macOS uses to put its iPhone app on an iPhone, signed with
that person's own Apple account. UseAlibi starts it and talks to it one JSON object a line;
`src/main.rs` lists the messages.

- The Apple password is used for a sign-in proof (SRP) and dropped. It is not saved or logged,
  and it is not sent to UseAlibi.
- Apple also wants to know which computer is asking. That answer comes from an "anisette" server,
  by default `https://ani.iloader.app`, which UseAlibi does not run. It gets no email and no
  password. Set `UA_ANISETTE` to use another.
- What it needs for the weekly renewal is kept on the computer: the signing key, Apple's token for
  the developer service and a key to the iPhone, never the password. On a Mac that is the keychain.
  On Windows it is a folder that only administrators can open (`src/files.rs`), named in `UA_KEEP`;
  without that it is the Windows password store.
- It never revokes a certificate.

## Build

    cargo build --release --locked

The result is `target/release/ua-install` (`ua-install.exe` on Windows).

## Why this is here

It is linked with [apple-codesign-quick](https://crates.io/crates/apple-codesign-quick) 0.1.0,
which is under LGPL-2.1-or-later ([source](https://github.com/Dadoum/apple-crates)). With this
source you can change that library, build the program again, and put it in place of the one that
came with UseAlibi:

- Windows: `_internal\iphone\ua-install.exe` in the UseAlibi folder
- macOS: `UseAlibi.app/Contents/Frameworks/iphone/ua-install`. Changing a file in the app breaks
  its signature, so sign it again afterwards: `codesign --force --deep -s - UseAlibi.app`

`vendor/isideload` is [isideload](https://crates.io/crates/isideload) 0.6.4 (MIT) with one change, in
`src/auth/apple_account.rs`: the sign-in says it comes from UseAlibi. Apple refuses one that does not.

The other libraries, named in `Cargo.lock`, are under permissive licenses such as MIT and Apache-2.0.
