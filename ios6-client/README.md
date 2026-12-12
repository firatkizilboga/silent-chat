# SilentChat for iOS 6.1.6 (iPod touch 4th gen, armv7)

Native Objective-C UIKit client + zero-knowledge RTC sleep-wake daemon (`silentchatd`), built directly on `libsilentclient`, `libsilent`, and OpenSSL 3.5.

## Features
- **Zero Apple dependencies:** No Keychain, no CommonCrypto, no Apple TLS 1.0, no APNs, and `NSURLIsExcludedFromBackupKey` on the vault directory.
- **Bundled OpenSSL 3.5 TLS 1.3 + `cacert.pem`:** Connects straight to modern HTTPS SilentChat servers (Let's Encrypt ISRG Root X1) on 2012 iOS 6.1.6.
- **Passphrase-encrypted vault (`SCV1` + `SCW1` + `SCM1`):** Argon2id (16 MiB / 3 iters tuned for the A4's 256 MB RAM) + AES-256-GCM.
- **`silentchatd` RTC-wake daemon:** Sleeps cleanly in deep sleep, wakes via `IOPMSchedulePowerEvent` (60s active / 180s idle), polls `GET /messages?since=<id>&limit=1&timeout_seconds=0` without ever touching your passphrase or keys, and triggers native iOS 6 notifications (`New encrypted message`).
- **`scripts/deapple.sh`:** Reversible script to unload Apple phone-home `LaunchDaemons` and null-route Apple domains in `/etc/hosts`.

## Build `.deb` (macOS or Linux with `clang` + `ldid` + `iPhoneOS6.1.sdk`)

```sh
chmod +x scripts/build-ios6.sh
IOS6_SDK=/path/to/iPhoneOS6.1.sdk \
OPENSSL_SRC=/path/to/openssl-3.5.9 \
./scripts/build-ios6.sh
```

## Install on jailbroken iPod touch 4G
```sh
scp build/silentchat-ios6_1.0.0_iphoneos-arm.deb root@<ipod-ip>:/tmp/
ssh root@<ipod-ip> 'dpkg -i /tmp/silentchat-ios6_1.0.0_iphoneos-arm.deb'
# Optional: disable Apple phone-home daemons (reversible with --revert)
ssh root@<ipod-ip> 'sh /Applications/SilentChat.app/deapple.sh'
```
