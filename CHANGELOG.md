# Changelog

## parley-ssh 2.0.0 (unreleased)

- No default settings file is read: `parley-ssh.properties` in Parley's settings folder is read only when
  `parley.ssh.configFile` names it.
- An SSH server no longer offers the `secure` (TLS) setting, which it can't use.
- SFTP: `read` is needed to open a file for reading, list a folder or look at a file, and `write` to change anything,
  as for FTP. The `sftp` permission is still needed too.

### Changed (2026-12-26: SFTP reads a user's folder as FTP does)

- The service reads the principal's `userRoot` as FTP does: a folder below the SFTP root (`/` is all of it), never
  a path on the machine. A user with no `userRoot` has no SFTP (it used to be `HOMES/USER`).
- New setting `parley.ssh.root`: the SFTP root, a path inside the DataStore or a `filesource:` URL. Without it the
  root is the DataStore, and with no DataStore `/ftp` (Windows `C:/ftp`), as FTP's is.
- **Before upgrading:** make the SFTP root the folder that is FTP's root (in the mail suite, the `.ftp` folder of
  the mail store), and change each `userRoot` that was a path on the machine into a path below it.

### Fixed (2026-12-23)

- **A shell command no longer crashes the server when pty4j isn't on the class path** (`NoClassDefFoundError:
  com/pty4j/PtyProcess`). The server starts and warns that only single commands work: an interactive login needs pty4j.

### Changed (2026-12-22: `SshServer` is a `ParleyServer`)

- **`SshServer` extends `ParleyServer`** (it was a `NioServer`). A connection is an `SshProcessor` that passes the hub's
  events to its `ServerSession`; the session and the SSH client are unchanged.
- **Settings:** the server has `ParleyServer`'s settings (more ports with `listeners`, buffer sizes); `NioServer`'s own,
  such as `maxInputBuffer`, are gone.
- It is listed as a `ParleyServer` service, so parley-server-admin can install it.
- **Admin settings:** host key folder, home folders, trusted user CA keys, revoked keys and the shell are described, so
  parley-server-admin shows them. A server given settings with `applySettings` is set up as `main` sets one up (host keys,
  logins, SFTP).
- **`SshClient` runs on a parley-core `Hub`** (it used `NioClient`). `getNioClient()` is gone.

### Changed (2026-12-18: PrivateKeys is in parley-net)

- **`PrivateKeys` comes from parley-net** (`us.bringardner.parley.net.security`), and `SshKeyWriter` writes a private key through `PrivateKeys.writePrivateFile` for every file system, instead of keeping its own copy of the local and other-file-system cases.

### Changed (2026-11-10: logging through System.Logger, To-Do 19.5)

- **Logging through `System.Logger`** (parley-core): `SshClient`, `SshTransport`, `ConnectionService`
  and `SftpClient` no longer set parley-net's default level (NONE, removed) when made; levels are set
  per object with `setLogLevel`. pssh (`client.Ssh`) still sets `parley.log.file=System.err` and `parley.log.level` from `-v`; its
  package includes parley-logging, which writes them (parley-ssh, a library, doesn't depend on it).
  log4j is no longer a test dependency.

### Changed (2026-11-07: parley-net's LoginSession)

- **Too many refused logins are asked of the session** (parley-net's `LoginSession.isTooManyLoginFailures()`), not of
  `NioConnection` with `instanceof`.

### Changed (2026-11-06: users, logins and permissions come from parley-iam)

- **parley-ssh uses parley-iam and the new parley-net**: the server's user registry (`authenticationProvider` or
  `setUserRegistry`, a parley-iam `UserRegistry`) says who the users are, checks passwords and answers permission
  checks. Every login goes through the session's `authenticate` (parley-net's one door); a server with no registry
  logs nobody in (the login is disconnected with "service not available" and the error names the setting).
- **Passwords**: `password` and `keyboard-interactive` send a `PasswordCredential` to the session's `authenticate`,
  and are offered when the registry checks passwords. Removed: `IPasswordAuthenticator`,
  `SshServer.setPasswordAuthenticator`, `getPasswordAuthenticator` and `aclPasswordAuthenticator` (a custom password
  check is a `UserRegistry`). `PasswordAuthMethod()` and `KeyboardInteractiveAuthMethod()` / `(String prompt)` take no
  authenticator.
- **Public keys and certificates**: `IPublicKeyAuthenticator.authenticate` returns a `boolean` (may this key or
  certificate log in as the user) instead of a principal; `AuthorizedKeysAuthenticator` and
  `UserCertificateAuthenticator` no longer look the user up. `publickey` is a parley-iam `ProofCredential` of
  `StoredCredentialType.SSH_PUBLIC_KEYS` whose verifier is the key check and the signature: a query without a
  signature is the server's `probe`, a signed request the session's `authenticate`. `SshServer` overrides
  `authenticate` and `probe` for these proofs: the key comes from the public key authenticator (the registry keeps
  no SSH keys), and the user must be one the registry knows (`findPrincipal`).
- **`SshPrincipal` is removed** (parley-iam: no stand-in users): a user who logs in by key is the registry's
  principal. `ServerSession.getPrincipal()` and `CommandEnvironment.getPrincipal()` return a `ParleyPrincipal`;
  SFTP's `userRoot` is the principal's attribute.
- **`IServerAuthMethod.Result`**: `success(ParleyPrincipal)`, the new `of(AuthenticationResult)` and
  `unavailable(reason)` (a registry that can't answer, which replaces throwing `AccessControlUnavailableException`);
  a success the session didn't log in is refused. `IServerAuthContext` adds `getRequester()`, `authenticate` (the
  session's) and `probe` (the server's).
- **Failed logins are counted by parley-net** (the session's login limits: the delay before the failure reply, and
  the disconnect, "too many authentication failures", after `maxLoginAttempts`). Only refused credentials count: a
  refused key query, an unknown method or a password change request no longer use up attempts.
- **Permissions** (`exec`, `shell`, a subsystem's name, `forward`) are always asked of the registry (before, a server
  without an access control list allowed everything). A registry that can't answer gets "service not available" and
  the client is disconnected, never "not permitted".
- **The service (`SshServer.main`, `ServiceSetup`) needs a user registry**: without
  `parley.ssh.authenticationProvider` it doesn't start (it used to run with keys and certificates only, for any user
  name).

### Changed (2026-11-06: files are FileSources)

- **Key, certificate, known_hosts, authorized_keys, KRL and config files are parley-files `FileSource`s**, not
  `java.io.File`s: `SshCertificate.load`, `SshKeyLoader.load` and `loadPublic`, `SshKeyWriter.write`,
  `KeyRevocationList.load`, `KnownHosts(FileSource)` and `getFile()`, `AuthorizedKeysAuthenticator` (its constructor's
  function, `forHomes` and `forFile`), `UserCertificateAuthenticator.fromFile`, `HostKeyProviders.fromFiles` and
  `generated`, and `SshAgent.identityAgent`. They can come from any file system parley-files reaches; paths parley-ssh
  works out itself (`~/.ssh`, `hostKeyDir`, `homes`, the service's folders) are on the local disk, from the new
  `SshFiles.local`, never from `FileSourceFactory.getDefaultFactory()`.
- **parley-files is a dependency**, no longer optional: the service's SFTP no longer checks that it is on the class path.
- A private key on the local disk is still created owner-only in one step (parley-core's `PrivateKeys`); on another
  file system it is created, its permissions set, and then written.
- Still `java.io.File`, because the operating system needs a local path: a command's or shell's working folder
  (`ProcessCommandFactory`, `ProcessShellFactory`), `/dev/tty`, and the Windows agent's named pipe.

### Changed (2026-11-02: logins when the user list can't answer, To-Do 3.5)

- **A login the access control list can't check is disconnected with "service not available"** ("Can't check logins
  now, try again later"), not counted as a failed login: passwords and keyboard-interactive are checked with
  parley-net's `checkLogin` (`aclPasswordAuthenticator`), and a public key or certificate login reads the user from
  the list with `findPrincipal`, so an outage no longer logs a user in by key without the list's settings (its
  permissions and root).

### Changed (2026-11-02: parley-net's IPrincipal split, To-Do 3.2)

- **`SshPrincipal` is an identity only** (parley-net 2.0.0's `IPrincipal` has no `authenticate`).

### Changed (2026-11-02: durations and log settings, To-Do 2.19)

- **Times are durations** (`250ms`, `2m`; a bare number is ms): `loginFailureDelay`, `loginTimeLimit` and
  `frameTimeout`, read by parley-core and parley-net.
- **The `pssh` client's logging** sets parley-core's `parley.log.file` and `parley.log.level` (it set 1.x's `logFile`
  and `logLevel`, which are no longer read).

### Added

- **The settings this module reads are listed** in `META-INF/parley/settings.list`, so a Parley server's
  start-up check (parley-net's `KnownSettings`, To-Do 2.16) knows them and warns only about a setting
  nothing reads. A test checks the list has every name the code here reads.
- **Post-quantum key exchange `mlkem768x25519-sha256`** (ML-KEM-768 with X25519, OpenSSH 10's default), in
  both `Ssh`/`SshClient` and `SshServer`. It is offered first where the JDK has ML-KEM (Java 24 and later,
  used through reflection so the Java 11 base level is unchanged) and left out on older JDKs. Turn it off with
  `KexAlgorithms -mlkem768x25519-sha256` or `setKeyExchanges(...)`. `IKeyExchange.isSharedSecretString()` lets a
  method hash K as a string, as the hybrid methods do.
- **`shellCommand` setting: a program to run as the shell.** `parley.ssh.shellCommand=/opt/fsh/bin/fsh -i -l` runs
  that program with `ProcessShellFactory`, on a real pseudo terminal when the client asks for one and pty4j is
  on the class path, so the shell has a controlling terminal and job control (an in-process shell such as fsh's
  `FshShellFactory` has neither under a service). `ProcessShellFactory` takes the command line as a second
  constructor argument.
- **`Ssh`: an `ssh` command** with OpenSSH's options and `ssh_config` files (Host, Match, Include). It
  checks host keys against `known_hosts` and asks about new hosts. It logs in with the agent, key files
  (asking for a passphrase only for a key the server accepts), keyboard-interactive and password. It gives
  shells a pseudo terminal with the local terminal in raw mode and window size changes sent, and supports
  `~` escapes, jump hosts (`-J`, ProxyJump) and ProxyCommand, `-L`/`-R` forwarding, agent forwarding, SendEnv/SetEnv and the remote exit status. See the
  README's "The ssh command".
- **`SshServer.main`: an SSH server run as a service** (systemd, launchd, a Windows service). Settings from
  the command line (which wins) and `parley-ssh.properties` in Parley's administrator folder (`/etc/parley`, Windows
  `%ProgramData%\Parley`, or `$PARLEY_CONF`'s folder); host keys made once in its `ssh` folder; logins with
  passwords (the access control list), each user's `.ssh/authorized_keys` under `parley.ssh.homes` and user
  certificates from trusted CAs (`parley.ssh.trustedUserCaKeys`); SFTP to each user's home (the access
  control list's `userRoot`, as FTP, else the home folder). It runs with parley-net's `ServerMain.run`: it exits with 1 when the server can't
  start, and stops when the process is stopped. Every session runs as the service's account.

### Changed (needs a configuration change)

- **Property names** (Parley 2.0.0; the old names are no longer read): `SshServer`'s prefix is `parley.ssh`
  (was its class name), and its settings are lowerCamel: `parley.ssh.port`, `parley.ssh.hostKeyDir`,
  `parley.ssh.shellFactory`, `parley.ssh.revokedKeys`, `parley.ssh.keyStoreName`, `parley.ssh.maxLoginAttempts` ...
- `parley.sftp.sharedStore` and `parley.sftp.serverId` (the SFTP server) are `parley.ssh.sftp.sharedStore` and
  `parley.ssh.sftp.serverId`.

## parley-ssh 1.1.0 (unreleased)

### Added

- **SFTP writers keep out of each other**, across sessions and servers sharing the store (parley-net 1.1.0's
  `StoreLocks`; `parley.sftp.sharedStore` = `off`, `host` or `cluster`): a file open for writing holds its
  lock until it is closed, and writing it, removing it, renaming it or changing its size from another session
  is refused at once (`SSH_FX_LOCK_CONFLICT`). Reading takes no lock. The store's lock directory is hidden.
- Dependencies: parley-net and parley-files 1.1.0.

### Changed (no code change needed)

- A rename that replaces a file does it in one step where the store can (`renameTo(dest, true)`), instead of
  deleting the file first.

## parley-ssh 1.0.0 (2026-10-16)

BjlSsh (`us.bringardner:bjl_net_ssh` 1.0.0-SNAPSHOT, never released) is now **parley-ssh**, part of
the Parley library family. Besides the new names (below), it adds what OpenSSH users expect:
certificates, agents, key options and revocation, security keys, real terminals and SFTP up to
version 6.

### Added

- `HostKeyVerifiers.withLookup(lookup, fallback)`: check a host key with an outside source first
  (RFC 4255 VerifyHostKeyDNS), e.g. parley-dns's `SshfpVerifier`, then the fallback (known_hosts...).
  parley-ssh does not depend on parley-dns.
- **OpenSSH certificates** (`SshCertificate`): user certificates (client `PublicKeyAuth.addCertificate`,
  server `UserCertificateAuthenticator` with trusted CA keys and optional principals) and host
  certificates (servers use `*-cert.pub` next to their keys; clients trust `@cert-authority` lines
  in `known_hosts`). `force-command`, `source-address` and the `permit-*` extensions are enforced;
  certificates with unknown critical options are refused.
- **authorized_keys options**: `command=`, `from=`, `expiry-time=`, `no-pty`, `no-port-forwarding`,
  `no-agent-forwarding`, `no-X11-forwarding`, `no-user-rc`, `restrict` and the options that allow
  things again, `permitopen=`, `permitlisten=`, `cert-authority` with `principals=`, and
  `no-touch-required` / `verify-required`. Lines with other options are still skipped.
- **Key revocation** (`KeyRevocationList`): OpenSSH KRLs and plain key lists, re-read when they
  change. Servers refuse revoked keys and certificates (`setRevokedKeys`, `RevokedKeys` property);
  clients refuse revoked host keys (`KnownHosts.setRevokedHostKeys`).
- **FIDO security keys** on the server: `sk-ecdsa-sha2-nistp256@openssh.com`,
  `sk-ssh-ed25519@openssh.com` and their certificates, with OpenSSH's touch and PIN rules
  (`setSecurityKeyTouchRequired`, `setSecurityKeyVerifyRequired`).
- **SSH agents** (`SshAgent`): log in with an agent's keys and certificates (`PublicKeyAuth.fromAgent`);
  `ssh-agent` (Unix, Java 16+), OpenSSH's Windows agent and PuTTY's Pageant.
- **Agent forwarding** (`ssh -A`): clients allow it with `ClientSession.setAgentForwarding` and ask
  with `SessionChannel.requestAgentForwarding`; servers give the session's commands `SSH_AUTH_SOCK`
  and Java code `ServerSession.openForwardedAgent`. Allowed by default, as in OpenSSH
  (`setAgentForwardingAllowed`).
- **Pseudo terminals** for operating system commands: with pty4j (a new optional dependency)
  `ProcessCommandFactory` runs commands on a real pty when the client asks for one, and the new
  `ProcessShellFactory` runs the login shell. The size follows the client's window.
- **SFTP versions 4 to 6**: the server speaks the client's version up to 6 (and `version-select`);
  the client asks for 3 by default, up to 6 with `SftpClient.open(session, version)`.
  `SftpAttrs` reads and writes every version (file type, owner names, nanosecond times).
- `ShellFactory` property: the shell is chosen by class name; a class that can't be made stops the
  server from starting.
- **fsh is the default shell**: with no shell configured, a server whose class path has fsh
  (`us.bringardner.fsh.ssh.FshShellFactory`) gives users fsh. `ShellFactory=none` turns
  it off.

### Changed (needs a code change)

- Maven coordinates: `us.bringardner:bjl_net_ssh` is now `us.bringardner.parley:parley-ssh`.
- Packages: `us.bringardner.net.ssh` (and `.algorithms`, `.client`, `.connection`, `.keys`,
  `.server`, `.sftp`, `.transport`) is now `us.bringardner.parley.ssh`.
- Module name (`Automatic-Module-Name`): `us.bringardner.net.ssh` is now `us.bringardner.parley.ssh`.
- Dependencies: `bjl_net_framework` and the optional `bjl_file_system` are now `parley-net` and the
  optional `parley-files`.

- Login limits are the shared ones of parley-core's `AbstractCoreServer`: `setMaxAuthTries`,
  `setLoginGraceTime` and `setAuthFailureDelay` are now `setMaxLoginAttempts`, `setLoginTimeLimit`
  and `setLoginFailureDelay` (also the `MaxLoginAttempts`, `LoginTimeLimit` and `LoginFailureDelay`
  properties), still with OpenSSH's defaults (6 tries, 2 minutes, 250 ms).
- PEM key loading moved to parley-core (`PrivateKeys`, `Pem`, `Der`); `SshKeyLoader` and
  `SshKeyWriter` keep their methods. `us.bringardner.parley.ssh.keys.Der` is gone.

### Changed (no code change needed)

- The EC point check and encoding (`SshPublicKeys.checkOnCurve`, `encodePoint`, `decodePoint`), the
  ECDSA DER conversion and the Ed25519 DER prefixes now come from parley-core (`Ec`, `Der`); same API.
- `SshBuffer` keeps its bytes in parley-io's `WireBuffer` (shared with parley-dns); its API and
  `SshException` on malformed data are unchanged. parley-io is now a direct dependency.
- The SSH identification string is now `SSH-2.0-ParleySsh_1.0` (was `SSH-2.0-BjlSsh_1.0`).
- New host key files are commented `parley-ssh host key`.
- The OpenSSH integration tests read `parley.ssh.it.host` / `parley.ssh.it.port`
  (were `bjl.ssh.it.*`).
- authorized_keys lines with options were skipped; the supported options are now used (see Added).
- The default algorithm lists include the certificate and security key algorithms (after the
  plain ones; a client asks for certificates first for hosts whose CA it trusts).
- **The SFTP server's `REALPATH` resolves symbolic links**, as OpenSSH's `sftp-server` does (it used to
  tidy `.` and `..` and leave a link as it was). Components are resolved one at a time, so `..` after a
  link is the parent of where the link leads; a link that leads nowhere resolves to the name it points
  at; the answer is the client's path (the root is `/`). Only the last component may be missing: a missing
  directory before it, and a loop of links, answer "no such file" (a missing directory used to be
  accepted and left as written). A link that leads outside the root is "permission denied". `SftpServerLinksTest`
  pins it, and every case was put to OpenSSH's `sftp-server`.

### Fixed

- A command run on a pty could see a 0 x 0 terminal: pty4j sets the initial size after the process has
  started. Where `/bin/sh` and `stty` exist, the command now starts through `sh -c 'stty rows R cols C;
  exec "$@"'`, so the size is set before it runs (the process is still the command itself).
- Port forwarding sometimes lost the end of the data (about half the time with several large
  transfers at once): when the far side closed the channel, the local socket was closed before
  the data already received had been written to it.
- The `secure` property (meant for TLS servers) is ignored by `SshServer` and `SshClient`: set,
  even without the class name prefix, it made them speak TLS so no SSH peer could connect.
  `SshServer.setSecure(true)` now throws `IllegalArgumentException`.
- Operating system commands no longer inherit the server's own `SSH_AUTH_SOCK`, which let any user
  use the server account's SSH agent.
- A version 4+ SFTP client that sent a file type without permissions made the server create files
  with mode 0.
