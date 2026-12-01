# Borte security invariants

The first table lists only what code holds today, each with the tests that
prove it; CI fails if a test named in it does not exist. The second lists what
the design promises and the phase that must prove it. A row moves up only with
its tests.

## Held by code

| Invariant | Enforcement | Evidence |
|---|---|---|
| The ceiling can never hold loopback, link-local, multicast, reserved or address-translation ranges, or a cloud platform's metadata endpoint | `ceiling.Parse` refuses the rule | `TestCeilingRefusesGatewayAndSpecialAddresses`, `FuzzParseCeiling` |
| The ceiling is read exactly as root wrote it: printable ASCII only, one canonical form, and errors that name the line without repeating it | `ceiling.Parse` | `TestParseCeilingRefusesMalformedInput`, `TestParseCeilingErrorsNeverRepeatTheLine`, `FuzzParseCeiling` |
| A destination or request is inside the ceiling only if rules holding all of its network cover every port it names, for its protocol | `Ceiling.Allows`, `Ceiling.Covers` | `TestCeilingAllowsOnlyItsDestinations`, `TestCeilingCoversOnlyWhatRootWrote` |
| The ceiling loads only from a regular file owned by root with mode 0640 or less, through no symlink, below directories only root can write | `ceiling.Load` | `TestCeilingFileModesRootMustHold`, `TestLoadCeilingRefusesFilesRootDoesNotHold` (Linux) |
| Every message to and from `borte-netd` has one bounded form for its verb: no trailing byte, no field the verb does not take, only canonical addresses, networks and ports, and a truncated message never crashes the reader | `netwire.Encode`, `netwire.Decode`, `netwire.DecodeReply` | `TestRequestsRoundTripInOneCanonicalForm`, `TestDecodeRequestRefusesMalformedInput`, `TestEncodeRequestRefusesFieldsTheVerbDoesNotTake`, `FuzzDecodeRequest`, `FuzzDecodeReply` |
| A reply carries a secret only where its verb needs one: a preshared key only in an accepted enrolment that asked for it; the proxy's question is answered only "yes, until" or "no", never "no such place" | `netwire.EncodeReply`, `netwire.DecodeReply` | `TestReplyCarriesOnlyWhatItsVerbNeeds`, `FuzzDecodeReply` |
| The protocol gives every verb one socket, and the proxy's question socket only the read-only question | `Verb.Socket` | `TestOnlyTheQuestionBelongsToTheQuestionSocket` |
| `borte-netd` takes its sockets only from systemd and only by name: another process's sockets, a missing, repeated or unknown name, or anything but a listening Unix seqpacket socket is refused, and the claim is cleared so no child inherits it | `activation.SeqpacketListeners` | `TestActivationHandsOverOnlyTheNamedSockets`, `TestActivationTakesOnlySeqpacketListeners` (Linux) |
| Each socket admits one peer UID, `borted`'s on the main socket and `borte-proxy`'s on the question socket, never root and never one UID on both; a refused peer is cut off unanswered | `netd.Serve`, `Config.check` | `TestServeAdmitsOnlyTheRightPeerAndVerbs` (Linux), `TestConfigRefusesBlurredSockets` |
| A verb on the wrong socket, a malformed or oversized message, or a passed file descriptor ends the connection before the handler sees it | `netd.serveConn`, `readPacket` | `TestServeConnEndsOnAnyRefusal`, `TestServeAdmitsOnlyTheRightPeerAndVerbs` (Linux) |
| A reply the protocol forbids, such as a secret its verb does not carry, never leaves `borte-netd` | `netd.serveConn` | `TestServeConnNeverSendsAReplyTheProtocolForbids` |
| `borte-netd`'s refusal logs name only the socket and the verb, as numbers, never a message's contents | `netd.serveConn` | `TestServeConnNeverLogsMessageContents` |
| Each socket holds a bounded number of connections, and a freed slot is reused | `netd.acceptLoop` | `TestServeLimitsConnectionsPerSocket` (Linux) |
| A grant or a web place becomes a kernel change only if the ceiling covers it, and the tunnel block can never be inside the ceiling | `Engine.decide`, `NewEngine` | `TestEngineRefusesGrantsOutsideTheCeiling`, `TestNewEngineRefusesATunnelTheCeilingCouldReach`, `FuzzEngineHoldsTheCeiling` |
| A device's address lies in the tunnel block and is never the gateway's own, the block's first or (IPv4) broadcast address, another device's, or in quarantine | `Engine.deviceAddr`, `Engine.decide` | `TestEngineRefusesAddressesOutsideTheTunnel`, `TestEngineEnrolsAndRevokesInFourSteps`, `FuzzEngineHoldsTheCeiling` |
| Revocation is four steps: the peer, every allow set, the open connections, and the address into quarantine for a day; expiry and "Everyone out" revoke the same way | `state.revoke`, `Engine.Sweep`, `Engine.rotate` | `TestEngineEnrolsAndRevokesInFourSteps`, `TestSweepEndsExpiredAccess`, `TestRotateServerKeySendsEveryoneOut` |
| The proxy hears "yes" only for an enrolled, unexpired, unlocked device granted that place, and only until the earliest end; everything else, an unknown place included, gets the same "no" | `Engine.may` | `TestMayAnswersOnlyForUnlockedGrantedDevices`, `FuzzEngineHoldsTheCeiling` |
| A request the kernel refuses changes nothing: the old state stays and the answer is Failed | `Engine.Handle` | `TestEngineKeepsStateWhenTheKernelRefuses` |
| No unlock window is longer than 24 hours, ends in the past, or outlasts its device's enrolment | `Engine.decide` | `TestEngineRefusesPastAndOverlongTimes` |
| A device is granted only networks of its own address family, and a new unlock window replaces the old element instead of leaving it | `Engine.decide` | `TestEngineRefusesAddressesOutsideTheTunnel`, `TestEngineRefusesPastAndOverlongTimes` |
| The firewall's configuration cannot misdirect a rule: a plain interface name, a canonical block, three distinct listener addresses inside it, a proxy UID that is not root | `firewall.Config.check` | `TestFirewallConfigRefusesWhatCouldMisdirectARule` |
| Set elements are encoded exactly as the kernel lays out concatenated keys | `grantKeys`, `backendKey`, `prefixMask` | `TestSetElementsMatchTheKernelsLayout`, `TestPrefixMaskSetsOnlyTheNetworkBits` |
| `inet borte` is replaced in one transaction at start, with exactly its six sets and four chains, and takes grants, unlocks and backends; removing what is already gone never fails a change | `firewall.New`, `Firewall.Apply` | `TestKernelTakesTheTableAndItsChanges` (CI, own network namespace) |
| Grants and unlock windows end by kernel timeout with nothing else running | `Firewall.Apply`, `timeout` | `TestKernelExpiresGrantsWithoutBorteNetd` (CI, own network namespace) |
| A grant of the other address family never reaches the kernel, and a refused change leaves nothing behind | `Firewall.applyOnce` | `TestKernelRefusesAGrantOfTheOtherFamily` (CI, own network namespace) |
| Private files, the server key and the state with its preshared keys, live in a directory only `borte-netd` holds (0700) as its own files of mode 0600 or less, are opened without following a symlink, have one plain name, and are replaced by one rename | `privfile.Read`, `privfile.Write` | `TestPrivateFileModesOwnerMustHold`, `TestPrivateFileNamesAreOnePlainName`, `TestPrivateFilesRoundTripAndRefuseWhatOthersCouldTouch` (Linux) |
| The server key file holds exactly one key in WireGuard's form and survives a restart; rotation replaces it in the kernel and on disk | `loadOrCreateKey`, `rotateKey`, `decodeKey` | `TestKeyFileHoldsExactlyOneKey`, `TestKernelOpensTheTunnelAndKeepsItsKey`, `TestKernelRotatesTheServerKey` (CI) |
| The tunnel interface is WireGuard or nothing: an interface of that name of another kind is refused, and the interface holds exactly the gateway's addresses | `wireguard.Open` | `TestKernelRefusesAnInterfaceThatIsNotWireGuard`, `TestKernelOpensTheTunnelAndKeepsItsKey` (CI) |
| A peer gets exactly one tunnel address, inside the block, and its preshared key; removing a peer twice is harmless | `Device.ApplyPeers` | `TestKernelAddsAndRemovesPeers` (CI) |
| Revocation reaches the kernel in four steps: the peer, the allow sets, then the device's conntrack entries, others' untouched; "Everyone out" leaves no peer and a new key | `kernel.Kernel`, `Device.DropConnections` | `TestKernelRevokesInFourStepsForReal`, `TestKernelDropsOnlyTheRevokedDevicesConnections` (CI) |
| The new state is saved before the kernel changes and the old one put back if the kernel refuses, so a restart never undoes a revocation; when the disk refuses, the kernel is not touched | `Engine.commit` | `TestEngineSavesBeforeTheKernelAndPutsTheOldStateBack` |
| A restart restores exactly what was saved, preshared keys and quarantine included, and puts the kernel back with it | `Engine.Restore`, `FileStore` | `TestStateSurvivesARestartExactly`, `FuzzEngineHoldsTheCeiling`, `TestKernelRestoresTheSavedStateAfterARestart` (CI) |
| A restart applies today's ceiling, tunnel and clock: grants and backends the ceiling no longer covers, devices outside the tunnel, and anything over are not restored | `Engine.Restore` | `TestRestoreTakesTodaysCeilingAndClock` |
| A damaged state file (unknown fields, another version, keys not canonical, anything twice) stops `borte-netd` instead of being guessed at | `DecodeSnapshot`, `Engine.Restore` | `TestRestoreRefusesADamagedState` |
| A shorter enrolment shortens an open unlock window, in the kernel too (found by fuzzing the restart) | `Engine.decide` | `TestEngineRefusesPastAndOverlongTimes`, `FuzzEngineHoldsTheCeiling` |
| `borte-netd` refuses to run as root, takes its peers' UIDs and its addresses only from root's unit, and reads the ceiling only from its fixed path | `parseConfig`, `run` | `TestNetdConfigTakesOnlyWhatRootMeant` |
| A device's configuration holds only checked values: canonical addresses and networks, non-zero keys, and an endpoint that is a DNS name or an IP literal and a port, so nothing can add a line (no `PreUp` or `PostUp`, no second peer) | `wgconf.Device.Text` | `TestDeviceConfigurationIsExactlyWhatTheAppsImport`, `TestDeviceConfigurationRefusesWhatCouldAddALine`, `FuzzDeviceEndpointNeverAddsALine` |
| The QR encoder draws what the standard specifies: Keybash's independently decoded codes module for module at level M, the standard's byte capacities for versions 1 to 20 at levels L and M, its alignment centres, and codes whose every block passes error correction | `qrcode.Encode` | `TestLevelMDrawsWhatKeybashDrew`, `TestCapacitiesMatchTheStandard`, `TestAlignmentCentresMatchTheStandard`, `TestLayoutsFillTheirSymbols`, `TestEveryCodeReadsBack` |
| A code in the terminal shows every module once, black on white whatever the terminal's colours | `qrcode.Terminal` | `TestTerminalDrawsEveryModuleOnce` |
| The installation writes exactly its eight files with fixed owners and modes: the ceiling `root:borte-netd 0640`, so the web process can neither read nor write it, each socket in one group, and the settings last, as the mark of a finished installation | `install.Plan` | `TestPlanWritesExactlyTheseFiles` |
| `borte-netd` runs as its own user with `CAP_NET_ADMIN` alone, `NoNewPrivileges` and a systemd sandbox: no internet sockets (netlink and Unix only), no privileged or resource system calls, other processes hidden in `/proc`; no Borte user can log in | `install.Plan` | `TestBorteNetdRunsWithOneCapabilityInASandbox` |
| No answer at install can add a line to a unit or a configuration: the binary's path, the endpoint and each ceiling rule are checked before anything is written; the tunnel block is never in a range the ceiling refuses, and a device's configuration never routes more than 64 networks | `install.Plan`, `install.ParseAllow`, `parseInstall` | `TestPlanRefusesAnswersThatCouldMisdirect`, `TestPlanRoutesAtMostOneConfigurationsNetworks`, `TestParseAllowTakesOneCeilingLine`, `TestInstallTakesOnlyCheckedAnswers` |
| The tunnel block is a random /24 that overlaps none of the host's networks or the ceiling, and never holds a metadata endpoint | `install.ChooseBlock` | `TestChooseBlockAvoidsEveryNetwork` |
| Forwarding is turned on by a unit ordered after `borte-netd`, which tells systemd it is ready only once its firewall is in the kernel, never by a `sysctl.d` file early in boot; that unit runs as a passing user of its own with `CAP_NET_ADMIN` alone, which the kernel requires for the setting | `install.Plan`, `activation.Notify` | `TestForwardingTurnsOnOnlyAfterBorteNetd`, `TestNotifyTellsSystemdOnceAndClearsTheVariable` (Linux) |
| On a host that forwarded nothing before Borte, the firewall drops every forwarded packet of the tunnel's family that neither comes from nor goes to the tunnel, so Borte does not make the host a router | `install.Plan`, `firewall.New` | `TestBorteNetdRunsWithOneCapabilityInASandbox`, `TestKernelForwardsOnlyTunnelTrafficWhenAsked` (CI) |
| The installer writes each file private to root, hands it to its owner and mode, then renames it into place, below directories that are root's alone and through no link; it runs, and writes into units, only programs no one but root can have changed | `install.Write`, `install.RootOnly` | `TestOnlyRootsDirectoriesAndPlainPathsAreWritten`, `TestKernelWritesEveryFileWithItsOwnerAndMode`, `TestKernelRootOnlyTakesOnlyRootsPrograms` (CI) |
| The settings root's CLI builds configurations from are taken only in the form the installer writes | `install.DecodeSettings` | `TestDecodeSettingsTakesOnlyWhatPlanWrites` |
| Root's CLI reaches `borte-netd` only through a child that holds `borted`'s UID alone, cannot be traced or read by another process of that UID, carries one main-socket request unchanged and refuses to run as root; the child never sees a device's private key | `ask`, `relay` | `TestKernelRelayConnectsAsItsOwnUserAndCannotBeRead` (CI) |
| Root's CLI gives a new device the lowest address the engine would take: never the gateway's, the block's first or last, another device's or one in quarantine | `devices.Free`, `devices.Addr` | `TestAddrIsWhatTheEngineTakes`, `TestFreeSkipsTakenAndQuarantinedAddresses` |
| Root's CLI never lists a preshared key, gives a device enrolled by its public key nothing secret, and never repeats text it refused as a key, which could be a private key pasted by mistake | `devices.List`, `devices.Remote`, `devices.ParseKey` | `TestFindAndListNeverShowAPresharedKey`, `TestRemoteCarriesNoSecretAndConfigOnlyCheckedValues`, `TestParseKeyTakesOnlyAPublicKeysForm`, `TestDeviceCommandsTakeOnlyAnAddressOrAKey` |

## Promised by the design

| Invariant | Phase | How it will be proved |
|---|---|---|
| The public side has one WireGuard UDP port; keyless UDP gets no answer; no TCP listener | 1 | Namespace lab scanning every TCP port and sending random UDP |
| Nothing reachable from `borted` can widen the ceiling | 1 | Requests outside the ceiling straight to the helper socket; a simulated compromised `borted` |
| No device-to-device traffic | 1 | Ping and TCP between two peers |
| Revocation stops traffic within one second, open connections included | 1 | Revocation during a live TCP stream; conntrack checked |
| Expiry holds with `borted` stopped | 1, 3 | Stop `borted`, move the clock, check traffic |
| The gateway's own loopback, link-local and metadata addresses are never reachable | 1 | Probes to each from a peer |
| Tunnel listeners accept packets only from `wg0` | 1 | A tunnel source address sent from another interface is dropped |
| `borte-proxy`'s UID can connect only to registered backends inside the ceiling | 1, 4 | Connections from that UID to other addresses, the gateway's own listeners and metadata addresses dropped |
| No user text reaches a configuration file or command | 1, 2 | Names with control characters refused; no `wg-quick` or shell anywhere |
| Devices' private keys and preshared keys are never stored by `borted`, logged or shown twice | 2 | Database, log and answer scans after QR enrolment |
| No API answer carries a secret | 2 | Every response schema checked |
| Every object is checked against its owner (no IDOR) | 2 | Each endpoint called with another person's object |
| Only allow-listed fields are accepted (no mass assignment) | 2 | Requests with extra fields such as `admin` |
| The admin page is reachable only from admin devices | 2 | Requests from an ordinary device dropped by nftables |
| Changing the ceiling, server key or admin devices needs a factor proved within ten minutes | 2 | Stale and fresh factor cases |
| The admin and unlock pages refuse a change that is not same-origin, though web places are same-site | 2 | Requests from a web place's origin carrying valid cookies |
| A locked device reaches only DNS, the unlock page and the web places' locked page | 3, 4 | Probes to every place before and after unlock |
| An unlock is bound to its device's key and address | 3 | Unlock from one device, traffic from another |
| A device reaches a web place only with a grant, whatever the `Host`, TLS name or address it sends | 4 | Requests naming every other place, a `Host` unlike the TLS name (`421`), absolute-form URIs and IP literals |
| An unknown web place and one not granted get the same answer, in DNS and HTTP | 4 | Byte comparison of both answers and of the DNS replies |
| A locked device's requests never reach a backend | 4 | Backend connection counters while locked |
| Web place access ends with `borted` stopped, and open connections close within one second when a grant ends or a device is locked or revoked | 4 | Stop `borted` and expire a grant; revoke during a WebSocket |
| The wildcard's key never leaves `borte-proxy`, and the wildcard never covers the pages' own name | 4 | `borte-certd` receives only the request; certificate names checked |
| Client-sent forwarding headers never reach a backend | 4 | Requests carrying `Forwarded`, `X-Forwarded-For` and `X-Real-IP` |
| An HTTPS backend is verified or pinned; nothing switches verification off | 4 | A backend with a changed certificate refused |
| Ambiguous message framing is refused | 4 | A request-smuggling corpus and fuzzing of the proxy |
| Web place logs hold no URL, query string, header or body by default | 4 | Requests with tokens in the query; log scans |
| No log holds a key, preshared key, TOTP secret or token | 1–5 | Every test's log output scanned for key formats |
| A default install opens no outbound connection | 5 | A namespace without a route out; egress counters |
