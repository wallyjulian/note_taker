# NoteTaker 5.0.4 — reverse engineering report

Date: 2026-12-04. Target: `/Applications/NoteTaker.localized/NoteTaker.app`.
Method: static analysis on the installed Mac. No decompiler, no REA engine, no binary execution, no network capture. Tools: `otool`, `objdump`, `nm`, `strings`, `plutil`, `codesign`, `lipo`, `unzip`, and two parsers written for this job (`objc_inventory.py`, `macho_stubs.py`).

## 1. Target identity

| Fact | Value |
|---|---|
| Bundle | `com.aquaminds.NoteTaker4`, version 5.0.4, build 189 |
| Executable | 15,000,912 bytes, universal x86_64 + arm64 |
| Built with | Xcode 26.2, macOS SDK 26.2, hardened runtime, PIE |
| Minimum OS | macOS 13.5 |
| Signature | Apple Mac OS Application Signing, team `8F48HWC35E`, App Store receipt present |
| Encryption | No `LC_ENCRYPTION_INFO` command; the code is not DRM-encrypted |
| Symbols | Stripped: 2,419 undefined symbols, no local defined symbols |

The bundle holds 728 files. There are 163 `.nib` files across six languages (`en`, `de`, `fr`, `es`, `ja`, `zh-Hans`), a Spotlight importer, a thumbnail extension, and a bundled `mp3lame.framework`.

## 2. Architecture

The app is an AppKit application with Objective-C model/controller classes and Swift modules linked in. `NSPrincipalClass` is `NTApp`; document class is `Book`.

`analysis/objc_inventory.json` holds the extracted metadata. From the x86_64 slice:

- 210 entries in `__objc_classlist`; 141 decoded into class records, 69 left undecoded (they use a pointer encoding this parser does not handle).
- 282 strings in `__objc_classname`, 6,594 in `__objc_methname`.
- 4,787 method implementations across the decoded classes, 3,484 distinct selector names.
- 17 categories decoded.

The undecoded entries are a real coverage gap. The class-name strings show they are mostly Swift/mangled types and protocol/category names, not the core Objective-C model.

Main subsystems by class name:

- Document model: `Book`, `Section`, `Page`, `ContentsPage`, `IndexPage`, `Entry`, `RTFEntry`, `HeadlineEntry`, `Link`, `Library`, `LibraryItem`.
- Persistence: `NTObjectSerializer`, `NTFileWrapper`, `CompressionController`.
- View/controller layer: 45 `NT*` classes (`NTApp`, `NTDocumentController`, `NTTextView`, `NTWebView`, `NTOutlineView`, `NTNetworking`, `NTRemoteMessenger`, …), plus `DrawerViewerController`, `FindController`, `HyperlinkController`, `ActivityViewerController`.
- Sharing: `NoteShareController`, `NoteShareControllerClient`, `NoteShareEditButton`, `NTRemoteMessage`, `NTRemoteMessenger`, `NTRemoteValue`.
- Crypto/licensing: `EncryptionController`, `KeySalt`, Swift `KeychainController`.
- Audio: four `MTCoreAudio*` classes and `mp3lame.framework` for voice memos.
- Telemetry: Swift `TelemetryDeck` types (`TelemetryManager`, `SignalManager`, `SignalCache`, `TrialConversionTracker`).

## 3. Document format

An `.ntx` notebook is a directory package. The bundled `NoteTaker User Guide.ntx` is a concrete sample:

```
Book.plist
Pages/<decimal page ident>        XML property list, one per page
Attachments/Image-<8 hex>.png|tiff, ...
Backgrounds/
```

`Book.plist` is an XML plist with `archiveVersion = 1` and one `rootObject`. Objects are encoded as `{className, objectId, objectProperties}` records; references are `{objectId}`; arrays and sets use `{archivedObject, objectId}`. This is a custom archive format written by `NTObjectSerializer`, not `NSKeyedArchiver`.

The sample book has 43 root properties, 4 sections, 26 page files, 86 attachments, `appVersion` 5.0.4, `entryIdentCounter` 1746, `pageIdent` 1716, and a `UUID`. The 20 pages sampled contained 564 `RTFEntry` objects. Entry bodies are stored as RTF text inside `NSConcreteTextStorage` records. Entry properties include `ident`, `timestamp`, `modificationTime`, `creator`, `lastModifier`, `priority`, `state`, `category`, and `parent` references.

Other document types from `Info.plist`:

- `.ntz` — compressed notebook, declared as a ZIP subtype.
- `.ntf` — folio, declared as a ZIP subtype. The bundled `Quick_Start.ntf` is indeed a stored ZIP containing `Book.plist`.
- `.ntm` — pagemark, declared as an XML subtype.
- Import: RTF, OPML, PDF, vCard, tab-delimited, OmniOutliner, NBML, DOCX, HTML, plist.

`Book` implements `saveCompressed`, `saveSelfContained`, `saveBookInfo`, `encryptData:error:`, `isEncryptedData:`, `changePassword:`, `checkPassword:`, and `getPasswordAndDecryptData:`. Password protection is therefore a per-book feature layered on the same package format.

The AppleScript dictionary (`NoteTaker.scriptTerminology`, a binary plist) exposes `NoteTaker`, `Book`, `Section`, `OutlinePage`, `Entry`, `Template`, and `NSTextStorage`. Commands: `indent`, `unindent`, `append`, `open URL`, `do JavaScript`, `link`, `archive`, `go`, `replace`, `stack`, `tile`. Entry properties include `contentsURL`, `contentsRTF`, `contentsHTML`, `currentURL`, `webContents`, `attachmentPath`, `tag`, `priority`, `state`, `date`, `modDate`.

## 4. Encryption and licensing

These conclusions come from the x86_64 disassembly and the stub map in `analysis/stub_map.txt`.

- `EncryptionController encryptionKeyForPassword:salt:saltLen:` (0x10023b680) passes `0x3e8` (1000) iterations and `0x10` (16) to a wrapper at 0x10051aa10, which calls a statically linked `PKCS5_PBKDF2_HMAC`. The `EVP_MD` it selects is at 0x100675638 with NID `0x40` and digest size 20, i.e. SHA-1. So: PBKDF2-HMAC-SHA1, 1000 rounds, 128-bit derived key.
- `encryptBuffer:length:toBuffer:encryptionKey:error:` (0x10023b8aa) calls `CCCrypt` with operation 0 (encrypt), algorithm 0 (AES-128), options 1 (`kCCOptionPKCS7Padding`), a 16-byte key, and a NULL IV. NULL IV means an all-zero IV. This is AES-128-CBC with PKCS#7 padding and a fixed IV.
- `encryptionHeaderWithSalt:hint:` (0x10023d8d3) allocates a 156-byte header beginning with the eight ASCII bytes `NTKRENCR`. The code compares an 8-byte magic and a 4-byte field, and handles a 127-byte hint buffer. The salt is 16 bytes, as shown by the key-derivation call and `CCRandomGenerateBytes`. `parseEncryptionHeader:salt:hint:` compares the same magic. The exact byte offsets of the salt and hint inside the header were not confirmed.
- `CC_SHA256` and CryptoKit `SHA256` are linked; SHA-256 is used elsewhere, not for the password KDF.
- `encryptSharingPassword:` / `decryptSharingPassword:` reuse this machinery for NoteShare credentials.
- OpenSSL is statically linked (CMS, EVP, AES, PBKDF2 code visible in strings). `getReceipt:`, `dictFromReceipt:`, and `appStoreReceiptURL` validate the Mac App Store receipt. StoreKit products `com.aquaminds.notetaker.monthlywithtrial` and `com.aquaminds.notetaker.annualwithtrial` appear in strings, alongside a legacy one-time purchase check.

Security observations, stated plainly:

- PBKDF2-HMAC-SHA1 with 1000 iterations is weak by current standards for password-derived keys.
- A zero IV in CBC mode makes the first ciphertext block deterministic for a given key and plaintext prefix. The random salt changes the key, which mitigates reuse across books but does not randomise messages under one key.
- The document package stores entry text as plain RTF when not encrypted; encryption is a per-book option, not the default in the sample.
- No code signature problem was found; the binary is Apple-signed and runtime-hardened.

## 5. Sharing and network

`NoteShareController` and `NoteShareControllerClient` implement a peer-to-peer sharing feature. Evidence from class methods and localised strings:

- Bonjour service `_noteshare._tcp.`; services are browsed, resolved, and cached. Direct IP/port connections are supported (`AddServer:`, `convertIpAdressesV2`, `convertIpAdressesV3`, `checkIpConnections`).
- `NTRemoteMessenger` handles UDP and TCP (`listenUDP`, `serverTCP`, `listenTCP`, `connectTCPInBackground:context:`), message compression (`compressMessage:length:level:`), per-id message encryption (`encryptMessage:length:encryptionId:`), reply tracking, client validation with timeouts, and a blacklist.
- `NTRemoteMessage` frames values of typed fields (char, int, long, float, double, string, date, data, directory), with `messageId`, `messageFlags`, `encryptionId`, and `compressionLevel` in the header.
- The server side tracks viewers, editor handoff, page-turn control, and attachment uploads/downloads. GRDB.swift source paths in strings show a SQLite cache backing this layer.
- iCloud Drive is enabled with container `iCloud.com.aquaminds.NoteTaker4` and CloudDocuments; `Book` has `isInICloud` and `moveToURL:completionHandler:`.

No runtime observation was performed, so the wire format beyond the method-level description is not verified.

## 6. Telemetry and external URLs

Strings and Swift class names show TelemetryDeck SDK code with a production endpoint `https://nom.telemetrydeck.com` and a persistence cache. Other embedded URLs: `https://api.ipify.org/` and `https://8.8.8.8` (reachability/public-address detection, inferred from context), search/dictionary sites used by entry actions, and AquaMinds feedback/privacy pages.

Sandboxed entitlements: user-selected file read/write, app-scope bookmarks, network client, address book, microphone/audio input, printing, iCloud ubiquity container and key-value store, push notifications (production), and temporary Apple Events exceptions for Safari and Chrome. There is no `com.apple.security.network.server` entitlement, so the sharing server's socket use is not explained by the declared entitlements alone.

## 7. Limitations

- No execution, attach, proxy, or packet capture. All behaviour claims come from static facts: metadata, strings, plists, and disassembly.
- 69 of 210 `__objc_classlist` entries were not decoded; Swift/mangled types are under-represented in the method inventory.
- The disassembly analysis used only the x86_64 slice. The arm64 slice was not separately disassembled; the two are built from the same source but I did not verify byte-level equivalence.
- Header field sizes in section 4 are inferred from constants in `encryptionHeaderWithSalt:hint:`; no encrypted sample file was available to confirm the layout.

## 8. Artifacts

- `analysis/objc_inventory.py` — Mach-O Objective-C metadata parser.
- `analysis/objc_inventory.json` — full class, ivar, property, protocol, and method inventory.
- `analysis/class_names.txt`, `analysis/method_names.txt`, `analysis/objc_classname_section.txt`, `analysis/objc_methname_section.txt`.
- `analysis/macho_stubs.py`, `analysis/stub_map.txt` — stub address to imported symbol map.
- `analysis/CHANGELOG.md` — session notes.
