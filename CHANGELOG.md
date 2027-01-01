# Changelog

All notable changes to Spectra-Cascadia (formerly SPECTER) firmware are documented here.

Version numbers follow the Halo Keymind Cascade release this one tracks (the
first four numbers, currently 1.19.0.3; its first three are the official
MeshCore release, 1.19.0), plus a fifth number for our own releases on that
base. That number resets to 1 when Keymind Cascade moves. Releases 1.17.1.1
through 1.18.0.6 used four numbers (official MeshCore + ours); before that,
internal numbers 2.0–2.6.

## [1.19.0.3.1] - 2027-01-01

Rolls in the repeater-relevant changes from Halo Keymind Cascade **1.19.0.3** (preview
`keymind-cascade-v1.19.0.3-xiao-s3-wio-preview1`), still on official MeshCore 1.19.0; it also carries official MeshCore
`dev` fixes that are not in an official release yet. **Auto-ported by the upstream-sync task and not yet tested on
hardware.** Only the 64-hop fix (a wire fix) is in the standard image; everything else is XL only.

### Fixed
- A flood that had already crossed 63 repeaters (1-byte path hashes) was forwarded with a 64th hash, which wrapped
  the 6-bit hash count to 0: it went back on air as a new zero-hop flood and was flooded again by every node that
  had forgotten it. It is now dropped as "path full". Reachable with the default `flood.max` 64 (standard and XL)

### Fixed (XL)
- Timers no longer go wrong after 24.8 days of uptime: the console counted as busy (so `radio.irq stop` stopped
  sleeping) until day 49.7, and a login lockout from weeks earlier could refuse app logins. Deadlines left alone for
  12 days are now retired
- A packet waiting for a busy channel is no longer forced out over a packet that is still arriving (preamble or
  header heard, within its airtime) once the 4 s wait runs out; it waits for that packet to end. Plain interference
  still times out after 4 s as before, and retries are still dropped

### Changed (XL)
- Packets still in the TX queue 60 s after being queued (airtime budget used up, busy channel) are dropped instead of
  going out late. The dropped packet is forgotten by the duplicate filter, so a later copy is forwarded
- SX1262 AGC lockup workaround under strong off-channel interference, on by default as in Keymind Cascade ("st"
  mode: register 0x08A3 keeps only bit 0, as in ST's driver; official MeshCore sets bit 0 of 0x08B5 instead). It is
  added to the chip's retention list next to the RX gain entry, so it survives the sleeps of `agc.reset.interval`
  and `radio.rxps`. The boot log says `AGC patch failed` if it couldn't be applied

### Added (XL)
- Status `err_events` (app status screen): bit 3 `ERR_EVENT_WATCHDOG_RESET` when the last reset was the watchdog,
  bit 4 `ERR_EVENT_PKT_EXPIRED` after a packet expired in the TX queue

### Upstream sync
Range reviewed: mikecarper/MeshCore `keymindCascade` 1a6e5376 → a72a7643 (Halo Keymind Cascade 1.19.0.2 preview 3 →
1.19.0.3, tag `keymind-cascade-v1.19.0.3-xiao-s3-wio-preview1`, 783 commits, including official MeshCore `dev`
through 86751ce7 and #4258), repeater-relevant files. No new official MeshCore release (still `repeater-v1.19.0`).

Ported:
- [Fix flood path hash count wrapping at 64 hops](https://github.com/mikecarper/MeshCore/commit/fb0aab44793d6d75afdc051b4b34310609602f6d) (official dev; standard and XL)
- XL: [Drop stale packets from the TX queue](https://github.com/mikecarper/MeshCore/commit/6b5494829aa6f2914c65cbe800300da76414e057) and [its follow-up](https://github.com/mikecarper/MeshCore/commit/c2d354ac0a4556de6fade3367cbef936d205b1a9) (official dev, PR #3394; Keymind's
  [per-profile version](https://github.com/mikecarper/MeshCore/commit/c38f0936e517b3dba627a7f1c1048665ab3f3973) is the same rule): 60 s max age, seen entry cleared, `ERR_EVENT_PKT_EXPIRED`
- XL: [Error flag in the repeater status response for watchdog reboots](https://github.com/mikecarper/MeshCore/commit/2dbe0561fa305c607102e9734b147f19382c07e2) (official dev; nRF52 there, the STM32
  reset flags here)
- XL: [Prevent stale TX deadlines from blocking relays after weeks of idle time](https://github.com/mikecarper/MeshCore/commit/9ee6ef2c010be386480fd9ad0adc22078e11eadf): our TX queue deadlines are
  per packet and short-lived, but the same quarter-wrap rebase fixes our console, login-lockout, AGC, discovery and
  noise-floor deadlines
- XL: [Keep queued transmissions from cutting off active SX126x LoRa packets](https://github.com/mikecarper/MeshCore/commit/f317de8d7e2ab28261c7d09bc85299f22fc98b7e) (protected receive)
- XL: SX1262 AGC lockup workaround: official [5c2e3c09](https://github.com/mikecarper/MeshCore/commit/5c2e3c099adf317623be5e7b07424e1a2281c295) / [24c199e3](https://github.com/mikecarper/MeshCore/commit/24c199e31336110e06782dc4f27b8499b93c21e8), with Keymind's
  [ST default and retention list](https://github.com/mikecarper/MeshCore/commit/1dab20c9b278dca7c593e6e535dd7e838afefe38)

Already have / not applicable:
- [TRACE and CONTROL payload bounds](https://github.com/mikecarper/MeshCore/commit/ba63c383c4360c710d23f92c568ccb35c247aea9), [PATH payload bounds](https://github.com/mikecarper/MeshCore/commit/a557c2fd882a9689069cea4e703120e0801250e0),
  [anonymous request reply-path bounds](https://github.com/mikecarper/MeshCore/commit/e7c410b55c3c796cd11bd4145620981d6ee0a47e): already checked
- [MULTIPART ACK hash](https://github.com/mikecarper/MeshCore/commit/17fb8b9e11fd9f103dec826ca06b5a772fdc6a01): we already hash a multipart ACK as the plain ACK
- [ClientACL: refuse to delete by an empty key prefix](https://github.com/mikecarper/MeshCore/commit/73afcffad96d979b124f85c5a775f44e3bf70467): `setperm` already refuses an empty key
- [Reset isReceiving() state in startReceive()](https://github.com/mikecarper/MeshCore/commit/1dbc06335ef6273103d3fc61caed7520fab24584) (#4258): we already clear it after every receive, send and hop
- [Return the packet to the pool when sendFlood() refuses it](https://github.com/mikecarper/MeshCore/commit/033dd4e6998d2de83091c22632d4b876c020e38d): no packet pool here
- [Let fresh ACK and PATH traffic pass deferred optional retries](https://github.com/mikecarper/MeshCore/commit/1a04b1eab9d935145489d077c600980ff9c45158): each queued packet already has its own deadline
- Periodic AGC reset off by default on SX1262 ([40ce686b](https://github.com/mikecarper/MeshCore/commit/40ce686b30f92c3882fd09c1dff1fbad14f5756c)): `agc.reset.interval` already defaults to 0
- [RXPS sleep limited to the profile's preamble](https://github.com/mikecarper/MeshCore/commit/08c394857de96970ef886cd11ddd00bdb89e7045): `radio.rxps` already sizes its windows from our preamble

Declined:
- [TX budget fractional refill](https://github.com/mikecarper/MeshCore/commit/02099f855222fc1dcc0275c1e2af43577d3e4d50): our refill runs once per send attempt, not every loop, so the rounding loss is
  under 1 ms per packet
- [Filter corrupted flood returns](https://github.com/mikecarper/MeshCore/commit/8f0b054df2d344c4e2c741d559a029212a492be5): a 16-entry path cache plus channel MAC checks; RAM and flash we don't have
- [repeat.hops / flood.hops](https://github.com/mikecarper/MeshCore/commit/cf8e12eccc421c80fbf6e826d23db6c000b58775) (short-path floods past the battery cutoffs): needs new saved settings and the
  settings page has no spare room in that block; next candidate if the layout changes
- `agc.patch` CLI and the one-time AGC timer migration (values under 600 s raised to 600 s): no spare saved setting;
  we keep the ST mode fixed and leave users' AGC timers alone. [agc.old auto full calibration](https://github.com/mikecarper/MeshCore/commit/820bb160d81d6eb39cd8e86d1b1f6a4c8958a96f),
  [temporary noise-floor interval](https://github.com/mikecarper/MeshCore/commit/3ac29a05ee3b004a5e805ec4225db866ea6008b4): not ported
- Frequency hopping (FHSS, [43c99267](https://github.com/mikecarper/MeshCore/commit/43c992674c17bd7b3df5c704ad937efcdff2179c) and follow-ups), SX1262 PRAM retune / radio2 preset recovery,
  [Public/#hamradio filter preset](https://github.com/mikecarper/MeshCore/commit/bacff47cc9f474391b611c34c8d231668268b449) (filter engine declined before), [ADV_TYPE_NONE adverts](https://github.com/mikecarper/MeshCore/commit/1b2e4404816d70f504443017770712f7780a024f)
  (companion contacts), SD06/nRF52/ESP32 OTA and bootloaders, Observer/MQTT/Wi-Fi, displays, GPS, sensors: out of scope

Size: standard image 63,356 bytes (EU 63,364), 8 bytes smaller. XL lower 62 KB 56.5 KB used (+728 bytes), static
RAM 14,576 bytes (+36).

## [1.19.0.2.4] - 2026-12-19

XL only; the standard image is unchanged apart from the version.

### Fixed (XL)
- `radio.rxps` saves power again ([#4](https://github.com/jade-on-mesh/spectra-cascadia/issues/4),
  fixed by evranch in [#5](https://github.com/jade-on-mesh/spectra-cascadia/pull/5)). Since 1.19.0.2.2 it drew
  about 27 mA: duty-cycled receive left RXEN and TXEN both low, so the SX1262 didn't sleep, and the receive
  timeout interrupt raised DIO1 and left it high, so the processor didn't either. RXEN is now held high after
  arming and the timeout interrupt is no longer enabled. Measured with `radio.irq stop` and `radio.rxps on`:
  4.8 mA on a stock board (7.7 mA without rxps), 2.0 mA with the LED removed and the regulator swapped

### Changed
- Docs: with radio2 relaying MediaMesh, use `powersaving off`. With `radio.irq stop` the chip sleeps most of
  the time, so the faster clock draws less overall (evranch: 8.5 mA off, 9.5 mA on, 12 mA deep). Without
  radio2 the clock setting makes no difference

## [1.19.0.2.3] - 2026-12-14

XL only; the standard image is unchanged apart from the version.

### Changed (XL)
- New installs start with `radio.irq stop` (the boot banner says to press Enter once before typing). Nodes
  upgraded from earlier versions keep their saved setting
- Faster radio2 hops: the radio's SPI runs at 8 MHz instead of RadioLib's 2 MHz (4 MHz under `powersaving deep`),
  and the spreading factor and coding rate aren't re-sent when both profiles share them. Shorter hops mean more
  listening time per cycle, shorter MediaMesh preambles and less time awake
- radio2 sizes its preambles from the 95th percentile of the last 64 hops (after the self-test, which still takes
  the largest hop) instead of the slowest hop since boot, so the MediaMesh preamble no longer varies between boots

### Added (XL)
- `stats-core` reports `radio_irq`, `stop_pct` and `rxsleep`
- `get radio.irq` shows `console=`: the share of time the chip was kept awake because someone was typing (the
  console stays awake 30 s after each keystroke), so a low `stop=` right after enabling it isn't mistaken for a
  failure to sleep ([issue #1](https://github.com/jade-on-mesh/spectra-cascadia/issues/1#issuecomment-7687337848))

## [1.19.0.2.2] - 2026-12-13

Power saving for solar nodes ([issue #1](https://github.com/jade-on-mesh/spectra-cascadia/issues/1)). XL only; the
standard image is unchanged apart from the version. Bench-tested on a DX-PJ26-V1.2 (test builds test1–test6).

### Added (XL)
- DIO1 on PC15 (DX-PJ26-V1.2 boards): a boot self-test (CAD) reports whether it is wired; all RX flags are now
  mapped to DIO1
- `radio.irq off|dio1|stop` (saved): `dio1` skips the SPI poll while DIO1 is low; `stop` puts the STM32 in STOP mode
  whenever it can, woken by DIO1, the console RX pin or an LSI RTC alarm (calibrated against SysTick). It sleeps
  while repeats wait in the TX queue, through received packets (header flags cleared, wakes at RX_DONE, longest
  airtime as a backstop), and between radio2 hops (made on the RTC's 50 µs ticks). Works without DIO1 by polling
  the radio from the RTC every 5–50 ms; radio2 needs DIO1 to sleep. The ADC is powered down between readings.
  `get radio.irq` reports wakes, `stop=`, `hops=` and `rxsleep=`
- `radio.rxps off|on|16|32` (saved, needs DIO1): SX1262 RX duty cycling (RadioLib `startReceiveDutyCycleAuto`),
  waits while radio2 is on; skips noise-floor sampling and the RSSI busy check; re-arms after other radio access

### Measured
- evranch (3.3 V bench): 11.3 mA (`powersaving deep`) → 7.7 mA in `stop`; 6.3 mA with the red power LED removed;
  4.7 mA with the AMS1117 also replaced by an AP2111H-3.3
- Busy Seattle mesh with radio2 (MediaMesh) on: STM32 stopped 68% of the time, no missed packets, checksum-error
  share 17.9% in `stop` vs 19.0% with it off

### Fixed (XL)
- The build disables the HAL EXTI module, which made `attachInterrupt()` a no-op; EXTI is now set up by registers

## [1.19.0.2.1] - 2026-12-07

Rolls in the repeater-relevant changes from Halo Keymind Cascade **1.19.0.2** (preview
`keymind-cascade-v1.19.0.2-preview3`), still on official MeshCore 1.19.0. **Auto-ported by the upstream-sync task and
not yet tested on hardware.** Everything here is XL only (none of it is a security or wire-compatibility fix); the
standard image is unchanged apart from the version.

### Changed (XL)
- Automatic flood/direct retries keep room for ACKs and replies: a retry only takes a TX-queue slot while more than
  a fifth of the queue (1 of 8 slots) stays free; otherwise that retry is given up
- A retry still facing a busy channel after the 4 s listen-before-talk wait is dropped (with its remaining retries)
  instead of being forced out over another packet. Original packets and ACKs are still sent after the wait as before
- Each busy spell gets its own 4 s wait: a queued packet that saw a clear channel but was held by the airtime budget
  starts a fresh wait the next time the channel is busy

### Added (XL)
- `get radio.chip` → `SX1262` (upstream reply text, no `> ` prefix)

### Upstream sync
Range reviewed: mikecarper/MeshCore `keymindCascade` f35d9e19 → 1a6e5376 (Halo Keymind Cascade 1.19.0.1 preview 3 →
1.19.0.2 preview 3, tag `keymind-cascade-v1.19.0.2-preview3`, 98 commits), repeater-relevant files. No new official
MeshCore release (still `repeater-v1.19.0`).

Ported (XL):
- [Protect ACK capacity under retry congestion](https://github.com/mikecarper/MeshCore/commit/e047c3e3719a584494079d7883359cad42be0386): the retry packet reserve
  (`min(pool/5, 6)` → `TXQ_SIZE/5` on our 8-slot queue) and dropping a still-blocked retry (`ChannelAdmission::DropRetry`)
- [Report the LoRa chip through the Keymind CLI](https://github.com/mikecarper/MeshCore/commit/a7aa3ea542ca4abf5a382e14fdca42b0126db19a) (`get radio.chip`)

Already have / not applicable:
- Per-packet busy-wait tracking from [e047c3e3](https://github.com/mikecarper/MeshCore/commit/e047c3e3719a584494079d7883359cad42be0386): our TX queue has always
  timed the busy wait per queued packet (`busy_since`); only the reset on a clear channel was missing (added above)
- The passive (no-CAD) channel check for retries: our listen-before-talk doesn't restart RX for CAD unless `cad on`,
  so the final "one ordinary check" is the same check we already make
- [Fit constrained STM32 firmware](https://github.com/mikecarper/MeshCore/commit/2f9c98a7f08a12700f0807bf6b35e7f06ebaa81c): size-only refactor (compact prefs/rxdelay
  code for their STM32 builds), no behaviour change

Declined:
- [Relay public Meshtext traffic on MeshCore repeaters](https://github.com/mikecarper/MeshCore/commit/1a6e5376e4ed8550b2f0c5feaf08c2d786cbce7a): Meshtext
  (Meshtastic-compatible) relay on radio2, declined as before: a second protocol stack, settings file and ~2 KB+ code
- [Average I2C voltage history at per-channel sampling rates](https://github.com/mikecarper/MeshCore/commit/51b0e5d3cf63065a145cc4d4820b57d7108a522a)
  (`telemetry.volt.i2c.interval`): we have no telemetry history or I2C sensors
- [Round Companion radio settings on protocol readback](https://github.com/mikecarper/MeshCore/commit/fc24922408959b8888c6df6773f148b6e966fba4): companion only
- GFSK OTA speed/recovery ([d72c889f](https://github.com/mikecarper/MeshCore/commit/d72c889f0b047c5fa1139909a9cdffe0c33053b3)) and its RadioLib wrapper
  changes, browser OTA signing, [bootloader updates over Browser LoRa OTA](https://github.com/mikecarper/MeshCore/commit/a5f60a0cd5b89125fe6f79348d0bc163ba465399),
  nRF52/ESP32 firmware slots ([046fcc52](https://github.com/mikecarper/MeshCore/commit/046fcc5278396ce510c3a55968f908fe2bc9ee97)): OTA install, out of scope
- [Mesh games / room hosting](https://github.com/mikecarper/MeshCore/commit/0eb01e714e6c545d0b420e9e70ab9956f696f489), companion RTC/CLI inbox, Bluetooth DFU,
  [ESP32 packet pool sizing](https://github.com/mikecarper/MeshCore/commit/e9fd2a59d278487153160283b7eca66a2afaf28e), Heltec V4/RAK/T-LoRa RAM fits, docs
  ([one-byte flood limits](https://github.com/mikecarper/MeshCore/commit/5e7d0a9868d56df64284f75b8a89af97b4dd7cdf), power saving, Meshtext setup): out of scope

Size: standard image 63,476 bytes (EU 63,484), unchanged. XL lower 62 KB 51.1 KB used (+116 bytes), static RAM
14,316 bytes (unchanged).

## [1.19.0.1.1] - 2026-12-04

Rolls in the repeater-relevant changes from Halo Keymind Cascade **1.19.0.1** (preview
`keymind-cascade-v1.19.0.1-rak4631-preview3`), which is official MeshCore 1.19.0 (already ported in 1.18.0.3.2) plus
Keymind's own work. **Auto-ported by the upstream-sync task and not yet tested on hardware.** Everything here is XL
only: the standard (62 KB) build has 12 bytes left and none of it is a security or wire-compatibility fix. The
standard image is unchanged apart from the version.

### Changed (XL)
- Scoped floods that match no flood-allowed region: new `region unknown auto|allow|deny|all` (default `auto`, kept
  with `region save`). `auto`: a flood heard on radio2 is forwarded whatever its type; on `radio` only channel and peer
  text (`grp_txt`, `txt_msg`), and only while no named regions are set up (the default). `allow`: text only on both;
  `all`: every type; `deny`: none (the old behaviour). A scope that matches a flood-denied region is never let through.
  Both transport codes are kept. **This forwards more than before on a repeater with no named regions**: run
  `region unknown deny` and `region save` for the old behaviour
- Floods scoped to `#BlackHole86` are never forwarded, whatever the region rules (a sink scope)
- `region denyf * except-text`, `except-advert` or both: the wildcard can deny un-scoped floods but still let text
  and/or adverts through. `region get *` and the region list show the selection; `region denyf *` / `allowf *` clear it
- For 45 s after a power-on or brownout reset nothing is forwarded (own adverts and replies still go out), so a
  node on a marginal supply doesn't brown out again on its first relays. Not after a watchdog, reboot or low-battery wake
- Admin CLI replies (`tx.reply`): a command that came in on `radio` is always answered on `radio` (`off` → radio,
  `radio2` → both); one from an `rx`-only radio2 is answered on `radio` with `auto` or `radio2` (unless `force`)
- A login heard on an `rx`-only radio2 that can't answer it (no crossing) is left alone, not answered, not marked
  seen and without touching the replay check, so the same login heard on `radio` is answered there
- A relayed direct ACK is marked seen only once a copy is queued: with a full queue, the previous hop's resend
  gets through instead of being dropped as a duplicate
- A direct ACK retry is cancelled only by the next hop's own copy (our path minus its hash, same hash size), and
  only after our copy went out. The same ACK coming back along another return route no longer cancels it
- TRACE packets whose route isn't whole hashes, has more than 63 hops, or carries more SNR readings than hops are dropped
- `direct.retry.heard` uses the SNR floor of the spreading factor of the profile the packet arrived on (radio2)
- A remote CLI reply sent in the same second as its command takes a fresh reserved timestamp, so the next reply
  can't reuse it (same wire hash)

### Upstream sync
Range reviewed: mikecarper/MeshCore `keymindCascade` 6a6078b0 → f35d9e19 (Halo Keymind Cascade 1.18.0.3 preview 1 →
1.19.0.1 preview 3, tag `keymind-cascade-v1.19.0.1-rak4631-preview3`), repeater-relevant files, net of commits already
in official MeshCore 1.19.0. No new official MeshCore release (still `repeater-v1.19.0`).

Ported (XL):
- [Forward unknown flood scopes with an empty region map and stop BlackHole86 at ingress](https://github.com/mikecarper/MeshCore/commit/21d9a0bdf320d6172bf2b3ba3f3219d7411e7dfc), [Limit unknown-scope forwarding to group and peer text floods](https://github.com/mikecarper/MeshCore/commit/98454037302443eaf7acd17040da353a2c6143cd), [Allow all unknown-scope flood types received on radio2 by default](https://github.com/mikecarper/MeshCore/commit/d54ba6420536b22616465bdf43035b080411b515), [Add an opt-in all-types mode for unknown flood scopes](https://github.com/mikecarper/MeshCore/commit/a67a14ba276bc62127fbf781705744902a9b54e3) (`region unknown`, exact names and replies)
- [Add an opt-in text exception to the unscoped wildcard flood deny](https://github.com/mikecarper/MeshCore/commit/17450b16cf69c11cdc6c63a83ad80a9599b72a44) and the wildcard-advert part of [Configure unscoped flood hops by payload and allow wildcard adverts](https://github.com/mikecarper/MeshCore/commit/6652b853b0b462849f704b3e3b1da03030c2847e)
- [Apply the cold-start repeat delay across MeshCore radio families](https://github.com/mikecarper/MeshCore/commit/e2e7734c9872d89e1a2b7ef2dc4a23bd207187f5) ([45 s](https://github.com/mikecarper/MeshCore/commit/8d2e4939b35c700010f0dbc2566e2234fca96859))
- [Keep primary admin CLI replies reachable](https://github.com/mikecarper/MeshCore/commit/791f78a460816f209179252d8fc968f57751eb82), [Reply on primary for admin commands on RX-only Radio2](https://github.com/mikecarper/MeshCore/commit/e1a219bf4925552916c5a492ba813cd131b6cc14)
- [Keep usable repeater admin replies across radio profiles and retries](https://github.com/mikecarper/MeshCore/commit/891c15534fd771e5bee93c6b218bfc319f5d6707): the deferred login on an isolated rx-only radio2 and the reserved CLI reply timestamp
- [Fix direct ACK forwarding and retry recovery](https://github.com/mikecarper/MeshCore/commit/9d2dbf547e594e6e2e96ac147fac3f94b3ec9920): ACK marked seen only once queued, exact next-hop ACK echo
- [Validate TRACE layouts and match retry SNR history](https://github.com/mikecarper/MeshCore/commit/5b6eca982b6a887f0dba422347e440b54ed4c246): the layout check (we don't retry TRACE, so the SNR-prefix part doesn't apply)
- [Keep MediaMesh airtime waits and link decisions profile-aware](https://github.com/mikecarper/MeshCore/commit/8f86587c63d0a9b4689fa482fc3b0e00c6a23760): the per-profile retry SNR floor (our airtime budget already waits per queued packet)

Already have / not applicable:
- [Honor forced flood return paths for direct repeater logins](https://github.com/mikecarper/MeshCore/commit/f35d9e196845888679eae95e5042c03f2784c1e0): we have no `set outpath flood`; a direct login already replies along a known path or floods
- [Time neighbor discovery replies on the request's radio profile](https://github.com/mikecarper/MeshCore/commit/8eaa1c4e02df356be4d8d66d98c4c60fa47b0220): our `discover.neighbors` keeps a fixed 60 s window
- [Battery Controlled Forwarding](https://github.com/mikecarper/MeshCore/commit/2e6e4558523c83d84896f3ce654893b98b132f25): `repeat.battery` / `flood.battery` since 1.18.0.2
- Official 1.19.0 changes merged into Keymind Cascade: ported in 1.18.0.3.2 (we keep official's password replies, e.g. `Error, must differ from guest and ro passwords`)

Declined:
- Per-type un-scoped hop limits `flood.max.unscoped.<type>` ([6652b853](https://github.com/mikecarper/MeshCore/commit/6652b853b0b462849f704b3e3b1da03030c2847e)): a tuning knob, not wire- or app-visible, and it needs a new 17-byte settings record; `flood.max.unscoped` still applies to all types
- Answering repeated read-only admin queries on the other profile when `tx.reply off` silences radio2 ([891c1553](https://github.com/mikecarper/MeshCore/commit/891c15534fd771e5bee93c6b218bfc319f5d6707)): `off` is the operator's choice; and the duplicate-text ACK replay ([9d2dbf54](https://github.com/mikecarper/MeshCore/commit/9d2dbf547e594e6e2e96ac147fac3f94b3ec9920)): companion / room server
- [Restore primary radio after failed Radio2 returns](https://github.com/mikecarper/MeshCore/commit/ecf3568adbc758afa37fbfaa9e885c0ae5ff3f83) and its packet-pool reserve: our profile switch already restores the previous tuple on failure and retries on the next visit; the TX queue evicts by priority instead of a shared pool
- [Enforce telemetry access](https://github.com/mikecarper/MeshCore/commit/2ca45d2df9ffd55e5f5a8bc353d17073a896aa2c) and [read-only telemetry queries](https://github.com/mikecarper/MeshCore/commit/9f1f6ac3b0127a65dc9a69f5c188620cfc1db41f): we have no `telemetry.access` or telemetry history CLI
- [Packet Filter v2.2](https://github.com/mikecarper/MeshCore/commit/2639ce04576ddc7534dac1b5678ca04a2a2ad659) (flood filter engine, as before), [GFSK OTA](https://github.com/mikecarper/MeshCore/commit/245ccb8786c23d7232d186d03761de87961187d7) and other OTA install/transport work, RX power saving / CAD / [TCXO](https://github.com/mikecarper/MeshCore/commit/4a19cba55a9032511992fa78e2c64bb7bdecc711) driver changes for other boards, [advert verification while scanning](https://github.com/mikecarper/MeshCore/commit/e536a9179b044146b2a6d9c0bd033e3bd47a6f73) (ESP32/nRF52), LR11xx/LR2021/SX1276, MQTT/Observer, Wi-Fi/ESP-NOW, GPS modes, displays, USB lock, idle polling: out of scope

Size: standard image 63,476 bytes (12 left; EU 63,484, 4 left), unchanged. XL lower 62 KB 51.0 KB used (+0.9 KB),
static RAM 14,316 bytes (unchanged).

## [1.18.0.3.2] - 2026-12-03

Rolls in the repeater-relevant changes from official MeshCore **1.19.0** (`repeater-v1.19.0`), which Halo Keymind
Cascade hasn't picked up yet (still 1.18.0.3), so the version stays on the Keymind Cascade 1.18.0.3 base.
**Auto-ported by the upstream-sync task and not yet tested on hardware.** The standard (62 KB) build is unchanged:
everything here needs the XL build's remote login, and the one radio fix has no room there.

### Security (XL)
- A CLI reply captured over the air and sent back to the repeater with its two hash bytes swapped decrypts with the same shared secret and used to run as an admin command. The last 16 CLI replies are now remembered (as hashes) and an incoming command that matches one is ignored (upstream `ReplyEchoGuard`)
- Remote CLI text must be valid UTF-8 without control characters (tab, CR and LF allowed), followed only by zero padding. Anything else is dropped and sets bit 8 (`ERR_EVENT_DIAG1`) of `err_events` in the status response
- Requests (status, telemetry, neighbours, …) have their own replay counter, separate from logins and CLI text (upstream `last_req_timestamp`)
- With the 12-entry access list full of admins, a login from a new key could silently push an admin out. Admins are now never evicted; the login (or `setperm`) is refused instead (`Err - invalid params` for `setperm`)

### Added (XL)
- `set ro.password <x>` / `get ro.password`: a read-only password. It logs in with permissions 1 (read-only role): status, telemetry and neighbours, no CLI. `set ro.password` with no value clears it (default: empty, read-only logins off)
- The admin, guest and read-only passwords must all differ, with upstream's replies: `Error, must differ from guest and ro passwords` (`password`), `Error, must differ from admin and ro passwords` (`set guest.password`), `Error, must differ from admin and guest passwords` (`set ro.password`)

### Changed (XL)
- Guest and read-only logins are shared-password logins: kept in RAM only, never saved, and they can only replace other unsaved entries in the access list, never a saved one. An admin login replaces the least recently active unsaved entry first, then a saved non-admin. A key that is already saved (an admin, or a `setperm` entry) keeps its role when it logs in with the guest or read-only password. A read-only login, like a guest, can't come back with a blank password
- A received packet whose LoRa header says it carries no CRC (so its payload was never checked) is counted as a receive error and dropped. XL only: the 62 KB build has no room for it

### Upstream sync
Range reviewed: meshcore-dev/MeshCore `repeater-v1.18.0` → `repeater-v1.19.0` ([cc2c3fa0](https://github.com/meshcore-dev/MeshCore/commit/cc2c3fa0e7e4af94dc0baeb966501174dc1538cf)). No new Halo Keymind Cascade version (still 1.18.0.3).

Ported (XL):
- [sec patch](https://github.com/meshcore-dev/MeshCore/commit/e4f89eb919dc6b749c67d057d87b0385c02d13e6): reply echo guard, UTF-8 text check with `ERR_EVENT_DIAG1`, separate request replay counter
- [Fix bug where a login from a new identity silently removes an admin](https://github.com/meshcore-dev/MeshCore/commit/d6045b5732e7cefc8ea0ebe297e6339739fdb86f)
- [Add a read-only password for repeaters and sensors](https://github.com/meshcore-dev/MeshCore/commit/50b7dd7301dec9beb9b18948aca41ae0f5fb9172) and [Track shared-password logins in RAM, tighten eviction and passwords](https://github.com/meshcore-dev/MeshCore/commit/0b1713f8dcd1928bbe2564288ba5f163f61f5047) (repeater parts; exact CLI names and replies)
- [Drop received packets whose LoRa header says no CRC](https://github.com/meshcore-dev/MeshCore/commit/c79500e6ad08b9e41174f99ae199c93b89299c29) (XL only: 24 bytes, the standard build has 12 left)

Already have:
- [Scope 0 rule fixes](https://github.com/meshcore-dev/MeshCore/commit/bd882a2aa207e997e125c90afec16c437da399c1): transport code 0 already gets the un-scoped hop limit and the wildcard's flood policy
- [Fix stack-buffer overflow in CLI reply buffers](https://github.com/meshcore-dev/MeshCore/commit/224658694ff722e4b1be17db1b1db1a72f855779): our reply buffer already holds the 3-byte tag + 160 characters
- [Reapply runtime RX boosted gain on SX126x AGC reset](https://github.com/meshcore-dev/MeshCore/commit/a94f510f27f1fe8a783d819cbdb95c415cd436e7): our AGC reset is a warm sleep, and RadioLib keeps the gain in retention memory
- [Refuse "nan" for the airtime factor](https://github.com/meshcore-dev/MeshCore/commit/83bd824f6c9b1b8e36f802a341d5b2201b647f7b): `af` / `dutycycle` use a fixed-point parser that already refuses it
- [Initialize the RadioLib receive error counter](https://github.com/meshcore-dev/MeshCore/commit/f688d99bafb7701298cf9a8f89852ed8d1a57610); [Saturate duplicate packet stats](https://github.com/meshcore-dev/MeshCore/commit/26e438904e19e374c798ce2dfd4b453e0f40741c) and [negative TX power](https://github.com/meshcore-dev/MeshCore/commit/85ad886589e29ec1dfb3f41ab00f97f3adc6d730) (already noted in 1.18.0.3.1)

Declined:
- [Telemetry push to subscribers (REQ_TYPE_SUBSCRIBE / UNSUBSCRIBE) on repeaters](https://github.com/meshcore-dev/MeshCore/commit/7df63ae26e8cbf7654a7bc3499238eee104a6556): a sensor feature (per-client deltas and snapshots, ≈0.5 KB RAM) for a board that only has battery and MCU temperature
- [get/set advert.loc](https://github.com/meshcore-dev/MeshCore/commit/bed72861924235a77fd71b6db0cc2e4902c112e4) and the GPS rework, GPS guard, `gps firstfix`: no GPS
- [min/max/avg history queries](https://github.com/meshcore-dev/MeshCore/commit/25c1867bbd910099f2b6777c48c489789b8930df): reverted upstream before the release ([74f1f5a1](https://github.com/meshcore-dev/MeshCore/commit/74f1f5a156739558c6dc08e26ad4e63535c0a7c5))
- CC310 mutex workaround (nRF52), BaseChatMesh fixes (companion), UI refactor, LR2021/LR11xx/kiss_modem, ESP32, displays, sensors: out of scope

Size: standard image 63,468 bytes (20 left; EU 63,476, 12 left), no code change; XL lower 62 KB 50.1 KB used, static RAM 14,316 bytes (+144).

## [1.18.0.3.1] - 2026-11-16

Rolls in the repeater-relevant changes from Halo Keymind Cascade **1.18.0.3** (preview `t096-v1.18.0.3-preview1`).
**Auto-ported by the upstream-sync task and not yet tested on hardware.**

### Fixed
- Adverts carrying bytes past the 32 signed app-data bytes are dropped instead of being checked against only the signed part and relayed with the unsigned tail (a varied tail would make "new" copies of a real advert). Both builds
- XL: adverts whose flags announce lat/lon or feature fields that aren't all there are dropped before relaying
- XL: a routed-direct advert is relayed only after its signature checks out (only the next hop checks it); forged ones were relayed unchecked

### Added (XL)
- `get/set radio2.advert on|off` (default on, saved): with a transmit-capable radio2, the periodic flood advert goes out on `radio` only and radio2 gets its own flood advert halfway between two of them (12 h interval: 6 h after each). A midpoint missed by more than a minute is skipped. `off` restores the old behaviour (radio, plus radio2 when crossing). Manual `advert` is unchanged

### Changed (XL)
- `set radio2 mediamesh` / `mediamesh-range` pick the regional MediaMesh channel from the saved radio frequency: US 911.150 MHz (250/125 kHz, SF7, CR5), EU868 869.525 MHz (125/62.5 kHz, SF5, CR7), AU/NZ/Brazil/Thailand/Vietnam presets 922.500 MHz, EU433 434.250 MHz. A custom radio frequency gets `Error: no regional MediaMesh preset; use tuple`. EU builds previously got the US channel. Saved radio2 settings don't change

### Upstream sync
Range reviewed: mikecarper/MeshCore `keymindCascade` a87b2a33 → 6a6078b0 (Halo Keymind Cascade 1.18.0.2 alpha 1 → 1.18.0.3 preview 1, including the later 1.18.0.2 work). No new official MeshCore release (still `repeater-v1.18.0`).

Ported:
- [Validate advert metadata and direct relay signatures](https://github.com/mikecarper/MeshCore/commit/c9679056a2763ff811899810da4351ce67cf3071) and [Reject incomplete adverts before direct forwarding](https://github.com/mikecarper/MeshCore/commit/e2ab2c2f2ef6646a2c39c2ff02537fd12ff51c80) (standard build: the unsigned-tail rejection only, for flash)
- [Stagger radio2 flood adverts](https://github.com/mikecarper/MeshCore/commit/e936dc7eb4ec0152fe5697edf80ee06ee2beb7aa), [Add radio2 flood advert setting](https://github.com/mikecarper/MeshCore/commit/f3abf1d05cabc067e89832e0fcb5f0ab477664f6), [Preserve flood routing when staggered adverts are off](https://github.com/mikecarper/MeshCore/commit/b3bfbf3074f44151cd133e5897fe8561a465bf60) (exact CLI name and reply text)
- [Choose regional MediaMesh defaults from saved primary settings](https://github.com/mikecarper/MeshCore/commit/44ee364bea36b0202e291542a43b7092072fa7e9) (the `set radio2` presets)

Already have:
- [Saturate duplicate packet stats](https://github.com/mikecarper/MeshCore/commit/26e438904e19e374c798ce2dfd4b453e0f40741c): our status response reports 0 for the duplicate counters
- [Negative TX power in CommonRadioPrefs](https://github.com/mikecarper/MeshCore/commit/85ad886589e29ec1dfb3f41ab00f97f3adc6d730): `tx` is stored signed here
- Region reload invalidating cached transport keys: our region keys are recomputed whenever regions change

Declined:
- [Per-profile radio flood controls and deferred cross-profile floods](https://github.com/mikecarper/MeshCore/commit/5c193b1e0bba2d3f58cab5e81fd9d4d95c101397) and [MediaMesh forwarding region](https://github.com/mikecarper/MeshCore/commit/71e42b2e62fa3296646840cdada64230774d905c): a new flood-policy layer we don't carry; `radio2.cross` covers our case
- [Split RX/TX repeater modes with bridge routing](https://github.com/mikecarper/MeshCore/commit/d270cd611a13430db57055fcb10e0022a954aed3): ESP-NOW/bridge hardware
- [Repeater radio presets](https://github.com/mikecarper/MeshCore/commit/6dea450861e56aedadafb1146706756b81047e8e) and [live-apply preset confirmation](https://github.com/mikecarper/MeshCore/commit/382bfa52243e360b5f9a8acd0b405dccf6343f4b): need a file system and live `set radio` apply (official keeps reboot-to-apply)
- [Wardriving filter default](https://github.com/mikecarper/MeshCore/commit/7724fad719512a0e2b9a45a9e169a169529cb831): part of the flood filter engine we don't carry
- [Emergency battery sleep](https://github.com/mikecarper/MeshCore/commit/0c7dec9f1989aa7c511ba62aa18b08bd19e30806) and [operating hours](https://github.com/mikecarper/MeshCore/commit/4518f3db81fbaf8cb06b574a7f87e3a7328b7f46): we have our own power saving and low-voltage cutoff; no budget for schedules
- [Automatic beacon TX power](https://github.com/mikecarper/MeshCore/commit/57670a2348b31879f7fe17c6e7c7e54cfaa1bc9a), [uncoded LoRa profiles](https://github.com/mikecarper/MeshCore/commit/0cc6bb77746e89785b6f1392f12f4b27d9152acf) (LR2021 only), [seven-day temperature/battery extrema](https://github.com/mikecarper/MeshCore/commit/ddc5533ec927b1ddf37f72aaff0a1ea68a313d69) (telemetry history)
- AGC/RXPS pulse maintenance, W12 multi-SF/PRAM experiments, LR2021/LR11xx/SX1268/T096 drivers, nRF52 crypto scratch, OTA install/pacing, ESP-NOW, USB logging, Companion, docs and tooling: out of scope

Size: standard image 63,476 bytes (12 bytes left; EU 63,484, 4 left); XL lower 62 KB 49.6 KB used, static RAM 14,172 bytes.

## [1.18.0.2.1] - 2026-11-15

### Changed
- Version numbering now tracks Halo Keymind Cascade: 1.18.0.2.1 is Keymind Cascade 1.18.0.2 + our release 1. The firmware is the same as 1.18.0.6 (radio2, power modes and calibration, USB updates). Version strings compare lower than 1.18.0.3–1.18.0.6 even though this is newer; go by the date.

## [1.18.0.6] - 2026-11-15

### Added (XL)
- `bootloader` (USB console only): restarts into the STM32's built-in ROM bootloader, which takes new firmware over the same USB-C port (115200 baud, 8 data bits, even parity). No ST-Link or BOOT0 jumper needed for updates. The firmware sets a backup-register flag and resets; the next boot jumps to the bootloader before anything else runs, including the watchdog (the ROM bootloader never feeds it). Refused over the air
- A half-flashed XL board (upper 64 KB missing) also accepts `bootloader` on the USB console, so an interrupted USB update can be retried without the ST-Link

Flash with a tool that erases only the firmware's own pages, so the settings pages (0x0800F800–0x0800FFFF, 0x0801FC00) survive: the MediaMesh Flasher's Spectra-Cascadia tab (Web Serial, coming after bench testing) or STM32CubeProgrammer in UART mode. The first install still needs an ST-Link.
**Not yet tested on hardware.**

## [1.18.0.5] - 2026-11-10

Power and battery-reading improvements from [vaddieg/meshcore-specter-dx-lr30](https://github.com/vaddieg/meshcore-specter-dx-lr30), another SPECTER fork with measurements on a battery-powered DX-LR30.
Not yet tested on hardware.

### Added
- `powersaving deep`: 8 MHz straight from HSI with the PLL powered down (vaddieg measured about 8 mA less on battery than 64 MHz). `powersaving on` stays 16 MHz. Both builds
- XL: `battery.charged [V]` calibrates the internal 1.2 V reference against a fully charged cell (default 4.20 V). The F103 has no factory calibration and the reference varies 1.16–1.24 V (up to ±3 %), which shifts the cutoff and battery thresholds
- XL: `get/set battery.vref` (1000–1400 mV), `get/set temp.offset` (−12…12 °C), `get temp`
- XL: `get/set battery.offset` (0–1000 mV): added to the supply reading when no `battery.pin` is set, for boards fed through a diode

### Changed
- ADC readings average 8 samples (was 4). Both builds

### Not taken
- vaddieg's STOP-mode sleep and serial auto-sleep: they removed both (missed packets and watchdog resets; 0.12 mA saved)
- Serial `dfu`: needs BOOT0 rewired, since the board's CH340 isn't connected to it
- Feeding a Li-ion cell straight to 3V3 through a Schottky diode: a full cell puts about 3.85–4.0 V on the rail, above the SX1262's 3.7 V maximum. `battery.offset` is there for diode-fed boards on a lower-voltage supply

Size: standard image 63,460 bytes (20 bytes left of 63,488); XL lower 62 KB 48.6 KB used. RAM unchanged.

## [1.18.0.4] - 2026-10-26

Rolls in the repeater-relevant changes from Halo Keymind Cascade **1.18.0.2** (preview `w12-v1.18.0.2-alpha1`). XL only; the standard build is unchanged apart from the version.
**Auto-ported by the upstream-sync task and not yet tested on hardware.**

### Changed (XL)
- `tx.reply` now applies only to CLI replies to a logged-in admin (including `tx.reply off` and `force`). Login replies, ACKs, status/telemetry responses, region/owner/clock queries and discovery answers follow the same profile rules as relayed packets (`radio2.cross`)

### Added (XL)
- `get/set discovery.node.responses on|off` and `get/set discovery.region.responses on|off` (both default on, saved): stop answering zero-hop node discovery, or anonymous region queries. Our own adverts and `discover.neighbors` are unaffected; the hidden-node rule still applies

### Upstream sync
Range reviewed: mikecarper/MeshCore `keymindCascade` e34e83e6b → a87b2a33 (Halo Keymind Cascade 1.18.0.1 → 1.18.0.2 alpha 1). No new official MeshCore release (still `repeater-v1.18.0`).

Ported:
- [Restrict dual-profile reply overrides to admin CLI responses](https://github.com/mikecarper/MeshCore/commit/c98684021ae05570517d86fa5a810afaf6c5685c)
- [Saved node and region discovery response switches](https://github.com/mikecarper/MeshCore/commit/4fd3358a45df7e55ea9a0899cd1fc0698ec4cd12) (exact CLI names and reply text)

Already have:
- [Direct-route echo retries for telemetry snapshots](https://github.com/mikecarper/MeshCore/commit/ea4b53ceee217f8eff4573571909c5c32454b995): our direct retries already cover every payload type, RAW_CUSTOM included
- [Retire stale channel-busy waits](https://github.com/mikecarper/MeshCore/commit/adb11e7b41f2d3c561bc6aba4ebf6c92a45623bd): our listen-before-talk wait is tracked per queued packet, so a dropped packet can't leave a stale wait behind
- [Apply saved TX power automatically](https://github.com/mikecarper/MeshCore/commit/65928aae9518e8722fcb012e079ead8b5833ea9e): `set tx` already applies at once
- [Warn admins on login while the default password is unchanged](https://github.com/mikecarper/MeshCore/commit/98c28580873fd5977d8d0721a1a4844e5a4b15f3): there is no default password here; remote login stays off until one is set over USB

Declined:
- [Apply `set radio` / `set freq` after a two-second handoff without reboot](https://github.com/mikecarper/MeshCore/commit/4f76345b676bc8cfd80ebecf4a075829c9ba6f84): official 1.18.0 keeps "reboot to apply"; we follow official until it changes
- [RX power saving (RXPS)](https://github.com/mikecarper/MeshCore/commit/2195d20b31141e92b8b28ec5d3c2672d447678ea) and [repeater PowerSaving](https://github.com/mikecarper/MeshCore/commit/60e9e41028c50cc13aebe9668536c1eb658a37ec): duty-cycled receive needs DIO1 wake-up, which the DX-LR30 doesn't expose (we poll), and risks missed packets; we have our own power saving
- [Busy-radio deferred apply / service restarts](https://github.com/mikecarper/MeshCore/commit/73c5f572eb4dfeeabd4926de6d1fefa5dc260d57): Companion, Wi-Fi, MQTT, BLE
- [Telemetry packet type controls](https://github.com/mikecarper/MeshCore/commit/bbe29fbf95e4e46cdf6946b65358c76830fd9a6a) and batch spacing: part of the telemetry history feature we don't carry
- LR1110/LR2021/W12 RF switching, nRF52/ESP32 SPI and IRQ work, bootloader migration, OTA direct transport changes, displays, Companion, docs and release tooling: out of scope

Size: standard 63,316-byte image (unchanged); XL static RAM 14,148 bytes.

## [1.18.0.3] - 2026-10-23

Adds Halo Keymind Cascade's **radio2** (a second LoRa profile, time-shared on the one SX1262), aimed at relaying MediaMesh next to the normal network. XL only.
Not yet tested on hardware; the scanner's real switch time on the DX-LR30 is still to be measured (`get radio2.status`).

### Added (XL)
- `set radio2 MHz,kHz,SF,CR,rx|rxtx[,preamble]`, `set radio2 mediamesh` (911.150 / 250 kHz / SF7 / CR5, rxtx), `mediamesh-range` (125 kHz), `set radio2 off`; `get radio2` warns when radio2 is within 6 kHz of radio's channel and suggests a centre
- Scanning: 4.6 symbols on the slower profile, then the rest of half its preamble on the faster one; a packet being received holds the profile. The first four hops each way measure the switch time (largest + 10%), which sizes the automatic preambles (radio 32, MediaMesh 48 on the default pair)
- Relays on the profile a packet arrived on; `set radio2.cross off|auto|on` (default off) copies relays and own adverts to the other profile. A radio2 copy has its own retry slot, and an echo only cancels the retry on its own profile
- `set tx.reply both|radio|radio2|auto|off [force]` (default both): which profiles replies to logins, requests, CLI and discovery use
- Discovery: a request with flag `0x02` gets the version-1 radio2 trailer (configured, mode, frequency, bandwidth, SF, CR)
- `get radio2.status`, `get radio2.scan`, `get radio2.timing` (alias `radio.timing`)

### Fixed
- Preamble length follows official 1.18 (`preambleLengthForSF`): 32 symbols at SF5–8, 16 above (was always 16). Both builds

### Changed (XL)
- The CLI and remote-admin handlers moved to the upper 64 KB (`XL_HI`), freeing ~14 KB in the lower 62 KB (14.7 KB now free there)
- Send queue: 8 slots (was 6) so each profile can hold copies

### Upstream sync
Ported from mikecarper's `docs/radio_profiles.md` (Halo Keymind Cascade 1.18.0.1): `radio2` / `rx` / `rxtx`, MediaMesh presets, `radio2.cross`, `tx.reply` (+ force), scan timing and automatic preambles, switch self-test, discovery trailer, spacing warning, status/scan/timing getters.
Left out: `tempradio2`, scheduled profiles (`radioat2`, `tempradioat2`), Meshtext, Ethernet over LoRa, Companion per-contact/channel/media routing, the two-minute advice delay.

Size: standard 63,316-byte image (+56: preamble rule); XL lower 62 KB 48.8 KB used, upper 44.6 KB of 63 KB, RAM +640 bytes.

## [1.18.0.2] - 2026-10-22

Rolls in mikecarper Halo Keymind Cascade 1.18.0.1 changes from after the last sync (up to [e34e83e6](https://github.com/mikecarper/MeshCore/commit/e34e83e6b), 2026-10-22). XL only; the standard build is unchanged.
Not yet tested on hardware.

### Added (XL)
- `set repeat.battery off|on|1-100` and `set flood.battery off|on|1-100`: stop relaying (everything, or floods only) when the battery drops below a percentage. `on` uses 10 % and 20 %; a number sets the threshold and turns it on. Relaying resumes 2 points above the threshold. Own adverts, replies and alerts still go out; pending relay retries are dropped while paused. Needs `battery.pin`: without it there is no battery reading and nothing is paused. Both off by default
- `get battery.forward` (`> battery=55% mv=3660 repeat=allowed flood=allowed`), and `set battery.empty` / `battery.full` (mV for 0 % / 100 %, default 3000 / 4200)
- `get guest` / `set guest on|off`: guest logins have a switch. `off` ends guest sessions at once. With `on` and an empty guest password, guests need no password (as Halo Keymind Cascade)
- `get guests [page]`: live guest sessions, one full key and last activity per page
- `get logins [page]`: the 16 keys that most recently tried to log in, newest first: 12-hex key prefix, attempt count, time and result (`accepted`, `wrong-password`, `guests-disabled`, `replay/state`). RAM only

### Changed (XL)
- Guest logins default to **off** on new installs. Nodes upgrading with a guest password already set keep guests on; nodes without one stay as they were (no guest access)
- `set guest.password` while guests are off replies `OK - guest logins are off (set guest on)`
- A cached guest can no longer log back in with a blank password; it must pass the current guest policy. Admins still can. A blank password doesn't count toward the login lockout
- A blank-password admin reconnect now gets the same replay (timestamp) check as a password login

### Upstream sync
Ported:
- [af106a0e](https://github.com/mikecarper/MeshCore/commit/af106a0ee) battery thresholds for repeat and flood forwarding (same commands, defaults, 2-point recovery and reply text; percentage from our battery.pin reading)
- [c433b40e](https://github.com/mikecarper/MeshCore/commit/c433b40e5) guest login switch and `get guests`
- [f68d4ca5](https://github.com/mikecarper/MeshCore/commit/f68d4ca54) `get logins` (we keep 8-byte key prefixes, not full keys, to save RAM; the display is the same)

Already have / not applicable:
- [862260de](https://github.com/mikecarper/MeshCore/commit/862260de1) AGC interval range: we follow official 1.18 (clamp to 1020 s)
- [e980d983](https://github.com/mikecarper/MeshCore/commit/e980d983b), [4dc3b43f](https://github.com/mikecarper/MeshCore/commit/4dc3b43f1) flood retry bucket CLI checks: we have no `flood.retry.bucket`
- [e4119a12](https://github.com/mikecarper/MeshCore/commit/e4119a120), [41564bf6](https://github.com/mikecarper/MeshCore/commit/41564bf6b) SX126x driver fixes: his RadioLib wrappers, not used here
- [21ab0b9d](https://github.com/mikecarper/MeshCore/commit/21ab0b9d4), [ca67494f](https://github.com/mikecarper/MeshCore/commit/ca67494f8) and other radio-profile work: needs a second radio profile

Declined:
- [f4ade738](https://github.com/mikecarper/MeshCore/commit/f4ade738d) noise-floor history: part of his telemetry history/upload system, which he also leaves out of STM32 repeaters
- [ab6412e7](https://github.com/mikecarper/MeshCore/commit/ab6412e73) battery ADC calibration: `battery.divider` already does this here
- [953ad6de](https://github.com/mikecarper/MeshCore/commit/953ad6def) flood filters / moderation rules engine: large, and we don't have the base feature
- Solar/MPPT, regulator modes, LED controls, ESP-NOW/UDP/RS232 bridges, Wi-Fi, BLE, MQTT, displays, new boards: other hardware

Size: standard build unchanged (63,260-byte image); XL +4.0 KB flash (≈3.5 KB left in the lower 62 KB), +356 bytes RAM.

## [1.18.0.1] - 2026-10-16

Covers official MeshCore `repeater-v1.18.0` and mikecarper Halo Keymind Cascade `v1.18.0.1` (preview1, incl. `v1.17.1.10`).
This release was ported automatically by the upstream-sync task and has **not yet been tested on hardware**.

### Fixed
- Floods with transport code 0 are treated as un-scoped (were dropped): the un-scoped hop limit and the wildcard's flood policy apply, as in Halo Keymind Cascade
- Packets with a payload version above 1 are no longer parsed or relayed (as upstream `Dispatcher`). This keeps Halo Keymind Cascade's new negotiated direct LoRa OTA frames (`F2 00 …`) off the mesh
- Forwarded direct ACKs now wait the random direct retransmit delay like other direct packets (upstream sent them at once). Multipart ACKs add it to their (remaining + 1) × 300 ms
- XL: `multi.acks` copies start after that delay, 300 ms apart, with the plain ACK last
- XL: encrypted requests and messages whose ciphertext isn't whole AES blocks are rejected before the MAC check (upstream stack overflow fix; our decrypt already ignored partial blocks)

### Changed
- Discover requests aren't answered when both `advert.interval` and `flood.advert.interval` are 0 (node doesn't want to be discoverable)
- `set af` accepts 0-9 and replies `ERROR: af must be 0-9` otherwise, as upstream
- XL: `set agc.reset.interval` above 1020 s is clamped to 1020 instead of refused, as upstream
- XL: remote CLI accepts the new `TXT_TYPE_CLI_COMMAND` (3) text type
- Offline toolchain: SCons pinned to 4.8.1, the version PlatformIO 6.1.18 asks for

### Added (XL)
- `power` (upstream 1.18): `batt:<mV> mV usb:n/a solar_chg:n/a ext:no charger:no` (this board has no USB, solar or charger sensing)

### Upstream sync
Ported:
- [9c9a2ba2](https://github.com/meshcore-dev/MeshCore/commit/9c9a2ba2db59) / [b74ba545](https://github.com/meshcore-dev/MeshCore/commit/b74ba545308f) MACThenDecrypt block-alignment check
- [6df5aaed](https://github.com/meshcore-dev/MeshCore/commit/6df5aaed4335) ACK forwarding (direct) had zero delay
- [01f9293b](https://github.com/meshcore-dev/MeshCore/commit/01f9293be073) transport code 0 = un-scoped, with keymind's [b842438e](https://github.com/mikecarper/MeshCore/commit/b842438e6469) (wildcard deny + hop limits apply; official alone would forward it even when the wildcard denies flood)
- [f19733e4](https://github.com/meshcore-dev/MeshCore/commit/f19733e47879) don't answer DISCOVER when adverts are off
- [0c3fe356](https://github.com/meshcore-dev/MeshCore/commit/0c3fe356d06e) `agc.reset.interval` clamp (the 1020 s range we already had)
- [41588d80](https://github.com/meshcore-dev/MeshCore/commit/41588d805253) `set af` 0-9 range and reply text (CommonRadioPrefs refactor; other CLI names and replies unchanged)
- [2c0ace25](https://github.com/meshcore-dev/MeshCore/commit/2c0ace2519d9) `TXT_TYPE_CLI_COMMAND`
- [77057aef](https://github.com/meshcore-dev/MeshCore/commit/77057aefdd39) / [6b696a4e](https://github.com/meshcore-dev/MeshCore/commit/6b696a4ef6db) `power` command
- keymind [938f6374](https://github.com/mikecarper/MeshCore/commit/938f63748799) direct LoRa OTA frames must not be relayed → payload-version filter

Already have:
- [95214e8c](https://github.com/meshcore-dev/MeshCore/commit/95214e8c4026) serial command buffer NUL-termination (our reader is bounded)
- [1d5283de](https://github.com/meshcore-dev/MeshCore/commit/1d5283de7678) StaticPoolPacketManager null/index checks (no packet pool here)

Declined:
- [2db4b406](https://github.com/meshcore-dev/MeshCore/commit/2db4b40617c3) `loop.detect` default `minimal`: we already default to `moderate` (stricter)
- [9bc60608](https://github.com/meshcore-dev/MeshCore/commit/9bc6060831a0) and follow-ups: REQ_TYPE_SUBSCRIBE / region load-save / DynamicConfigSerializer: sensor role and file-system prefs
- LR1110/LR1121/LR2021 radio fixes, new boards, FEM prefs, board loop hook, LED off, RadioLib pin, `gps diag`: other hardware or out of scope
- keymind: OTA install and identity restamping ([39eaf8d8](https://github.com/mikecarper/MeshCore/commit/39eaf8d8b7ef)), direct OTA transport itself, Ethernet/Wi-Fi/BLE/MQTT/Meshtext/MeshTalk, SD seeder, new variants: out of scope (OTA install stays paused, see Cheapeater OTA design)

Size: standard build 62,948 / 63,488 bytes (8 bytes smaller than 1.17.1.3); XL +128 bytes, RAM unchanged.

## [1.17.1.3] - 2026-10-15

### Added (XL)
- Relays mikecarper/MeshCore LoRa OTA packets (`PAYLOAD_TYPE_OTA` 0x0C) during a `tempradio` window, as his relay-only repeaters do, so Cheapeaters can sit between an OTA source and a destination. Packets are carried opaquely and ignored outside the window. Ordinary flood limits and region rules apply. Duplicates use a time-limited cache, so a copy re-sent after a loss is forwarded again while echoes are not. Active-transfer messages go at top priority and discovery at background priority; discovery is dropped first when the send queue is nearly full
- `normalradio`: ends a `tempradio` window early (2 s after the reply goes out)

## [1.17.1.2] - 2026-10-11

### Added (XL)
- `tempradio <freq>,<bw>,<sf>,<cr>,<minutes>` (upstream): try radio settings for N minutes, then switch back by itself. They're applied 2 s after the reply goes out. Saves made meanwhile keep the real settings, `get radio` shows both, and `set radio` cancels it
- `cad on|off` (upstream): before transmitting, ask the SX1262 whether a LoRa preamble is on the air (Channel Activity Detection) and hold back if so. `get cad` shows how often it found the channel busy
- `rxdelay <0-20>` (upstream, default 0 = off): weaker copies of a flood wait longer, so when the same packet arrives over several paths the copy received best is forwarded with its own path (Dispatcher::calcRxDelay, packetScoreInt). Instead of an inbound queue, a better duplicate replaces the queued forward. `get rxdelay` counts replacements
- `radio.watchdog <1-48 h|off>` (default 6 h): if nothing has been received for that long, re-initialise the radio and send an alert (when alerts are set up)
- Login attempt limits: 5 per minute (each costs a key exchange). After 3 wrong passwords in a row, logins are locked out for 1 min, doubling each time up to 16 min; a successful login resets it. Admins already logged in, or saved across reboots, are unaffected
- Neighbour RSSI and how many times each was heard: `neighbors.detail [page]` → `key:secs_ago:snr×4:rssi:times_heard`. `neighbors` keeps the upstream format
- libm (powf) linked into the upper half

## [1.17.1.1] - 2026-10-11

### Changed
- Version scheme: `ver` reports `Spectra-Cascadia v1.17.1.1` (official MeshCore 1.17.1 + our release 1). Same firmware as internal 2.6.0

## [2.6.0] - 2026-10-11

### Added (XL)
- Alerts to a channel you choose: `set alert.channel #name | public | <32/64-hex key> | off`, `set alerts on|off`, `alert test`. Nothing is sent until a channel is set. Messages use the standard channel-message format (`<node name>: <text>`), are sent as floods scoped to the default region, and are limited to one every 5 minutes:
  - low battery (`alert.battery <mV>|auto|off`; auto = cutoff + 150 mV), once until it recovers by 100 mV
  - low-battery shutdown, sent before going to standby
  - restart a minute after boot, with the reason and watchdog count (skipped after a `reboot` command)
  - back on after a low-battery shutdown
- `flood.ratelimit <1-60|off>` (default off): floods forwarded per minute from one source. The source is the sender hash for DMs, requests and paths, the key prefix for anonymous requests, and channel + first hop for channel messages. Adverts and ACKs are never limited. `get flood.ratelimit` shows how many were dropped

## [2.5.0] - 2026-10-11

### Added
- `discover.neighbors` (XL): one-time zero-hop "who's there?" sent to repeaters (upstream `sendNodeDiscoverReq`); answers are added to the neighbour list for 60 s. All builds now answer other nodes' discover requests (format, rate limit of 4 per 2 min and `since` filter as upstream)
- 128-entry neighbour list (XL; upstream keeps 50), stored as 8-byte key prefixes, which is more than the app requests. `neighbor.remove <hex>`
- Admin list kept across reboots (XL): admins and other non-guest roles go in the last 1 KB page of flash, saved 5 s after a change, as upstream `ClientACL`. 12 login slots (was 6). `setperm <pubkey> <perms>`, plus `get acl` over USB
- Region hierarchy as upstream: `region put <name> [parent]`, tree export with `^` marking home and `F` marking flood-allowed, `region get` shows the parent, `region home`, `region remove` refuses regions that still have children. `region def` and `region load` (indented import, also from the app's command screen) are XL-only
- Private `$` region names are accepted and listed but never match, as upstream, where their keys can't be set yet
- `get reset.reason`: power-on/brownout, watchdog (with a count since power-on), reboot command, software, reset pin, low-power or low-battery standby. Also printed at boot

### Changed
- `region list allowed` includes `*` first when un-scoped flooding is allowed (upstream `exportNamesTo`)
- Smaller `strcmp` (saves ~420 bytes, so the standard build still fits)

## [2.4.2] - 2026-10-11

### Fixed (XL)
- `multi.acks` now does what it does on upstream repeaters (`Mesh::routeDirectRecvAcks`): a forwarded direct ACK is sent as N extra multipart ACKs, 300 ms apart and counting down, then the plain ACK. v2.4.1 only stored the setting
- `allow.read.only` stays stored-only: upstream uses it only in room servers

## [2.4.1] - 2026-10-11

### Fixed
- The app's repeater settings screen: command tags (`XX|get name`) are now echoed on the reply as upstream does. The tag is removed before the USB-only check, so it can't be used to get around it

### Added (XL)
- Settings the app's screen reads and writes: `owner.info` (also in owner queries), `radio.rxgain` (SX1262 boosted RX gain), `int.thresh` (RSSI above the noise floor counts as a busy channel), `agc.reset.interval` (periodic warm reset of the radio front end), plus `allow.read.only` and `multi.acks` (stored only; fixed in 2.4.2)
- `neighbors` CLI command (upstream text format)
- `get/set dutycycle` (both builds), which maps to `af` as upstream does

## [2.4.0] - 2026-10-11

### Added
- XL build (`env:specter_xl`, `env:specter_xl_eu`) for chips with 128 KB flash. RadioLib and Crypto are linked into the upper 64 KB (`specter_xl.ld`) and shipped as a `.hex` that skips the settings pages
- Login from the MeshCore app: admin/guest passwords (`password`, `set/get guest.password`). Login stays off until a password is set
- Status, telemetry (LPP voltage and temperature), neighbours, access list, owner info and anonymous clock/owner/regions queries
- Remote CLI over the air for admins, plus upstream's `clock sync`. `prv.key`, `erase` and `log` are USB only, and remote `reboot` is delayed until the reply is sent
- Boot-time check that the upper half was flashed; build check that no global constructor lives there
- `test/host/test_xl.cpp`: key exchange checked against upstream's ed25519, plus an end-to-end protocol test

### Changed
- Firmware renamed **Spectra-Cascadia**. `ver` now reports `Spectra-Cascadia v2.4.0`, and the default name for new nodes is `Spectra-XXXX`

## [2.3.1-cascadia] - 2026-10-11

### Changed
- Default advert timing: periodic zero-hop adverts off (was 2 min), flood advert every 83 h (was 47 h)
- Upgrades from older versions migrate the old defaults (2 min / 47 h) to the new ones; custom values are kept

## [2.3.0-cascadia] - 2026-10-11

### Added
- `powersaving on|off`: 16 MHz core clock chosen at boot (SystemClock_Config reads the saved flag)
- Battery voltage: VDD via VREFINT, or a PB0/PB1 divider (`battery.pin`, `battery.divider`); `get battery`
- 7-day, 30-minute battery and temperature history: `get telemetry.volt|temp [page]`
- Low-voltage cutoff with standby and automatic resume: `battery.cutoff`, `battery.resume`
- Advert echo guard (6 h), counted as `advguard` in `stats`
- Upstream-format `stats-core`, `stats-radio` (noise floor, last RSSI/SNR, airtime), `stats-packets`

### Changed
- sprintf replaced by a minimal formatter; `-fsingle-precision-constant` added (~4 KB freed)
- Extended settings block v2 (`SPX2`): retry and clock settings reset to defaults on upgrade from v2.2

## [2.2.0-cascadia] - 2026-10-10

### Added (after mikecarper/MeshCore Halo/Keymind)
- Echo-cancelled automatic retries for forwarded floods and direct packets: `retry.preset`, `direct.retry.*`, `flood.retry.*`
- Adaptive/escalating coding rate on direct retries; next-hop SNR gate from a recent-repeater table (`get recent.repeater`)
- Mesh clock sync by consensus of signed advert timestamps: `clock.sync.mesh`, `clock.sync.samples`, `clock.sync.drift`, `clock.sync.mesh now`, `get clock.sync.status`; can correct backwards
- `stats` shows retry and echo counts

### Changed
- Replaces v2.1's forward-only "median of 3 adverts" clock learning
- Clock journal now resumes from the last record written, not the largest
- Manual `time` suppresses mesh clock sync until reboot
- New settings stored after the v2.1 config in the same page; upgrade keeps existing settings and identity
- RadioLib LR-FHSS code stubbed out to fit the 62 KB image

## [2.1.0-cascadia] - 2026-10-09

### Added
- USB serial CLI with upstream MeshCore repeater syntax and reply style: `get/set name, lat, lon, radio, freq, tx, repeat, advert.interval, flood.advert.interval, flood.max*, txdelay, direct.txdelay, af, path.hash.mode, loop.detect, public.key, prv.key, role`, `region …`, `advert`, `clock`, `time`, `ver`, `board`, `reboot`, `erase`, `log start/stop`, `stats`
- Settings stored in a dedicated flash page; build flags are first-boot defaults only
- Random identity generated from radio noise on first boot (replaces UID-derived key and `IDENTITY_SALT`)
- Region allow/deny flood flags, `*` wildcard, default scope for own flood adverts

### Changed
- Packet logging is off by default (`log start`) so serial tools see clean replies
- Image capped at 62 KB; unused HAL modules disabled to fit
- SNR/RSSI read from raw packet status (drops double-precision math)
- Build flag names: `LORA_FREQ_KHZ`, `LORA_BW_HZ`, `PATH_HASH_MODE`, `DEFAULT_SCOPE`

## [2.0.0-cascadia] - 2026-10-09

Forwarding rewritten to follow upstream MeshCore (Mesh.cpp + simple_repeater).

### Fixed
- Zero-hop adverts were sent as FLOOD and relayed mesh-wide every 2 minutes; now DIRECT with an empty path
- TRANSPORT_FLOOD / TRANSPORT_DIRECT packets were mis-parsed (transport codes treated as path length) and corrupted on relay
- DIRECT packets were relayed when our hash appeared anywhere in the path, without removing ourselves or deduplicating (broken DMs/acks, possible ping-pong between two SPECTER nodes)
- Advert timestamps went backwards after every reboot and wrapped at 49.7 days of uptime
- Preamble length 8 → 16 to match upstream
- Blocking `delay()` before every transmit left the radio deaf

### Added
- Region scoping: `REGIONS` (forward scoped floods for these hashtag regions) and `ADVERT_SCOPE`
- Flood hop limits, loop detection, payload-type filter, Ed25519 verification of forwarded adverts
- ACK, multipart ACK and TRACE direct forwarding
- Listen-before-talk, randomized retransmit delays, TX queue, airtime budget
- Flash journal for monotonic time and last flood-advert time; clock learning from verified adverts
- All radio/advert/policy settings as build flags; US/Canada preset by default, `env:specter_eu` for the old settings
- TCXO auto-detect with plain-crystal fallback
- `IDENTITY_SALT` option
- WFI sleep between polls
- Host-side tests in `test/host/`

## [1.1.0]

### Added
- **Ed25519 cryptographic signing** of ADVERT packets using rweather/Crypto library
- Deterministic key derivation from STM32 UID via SHA256
- Non-blocking receive mode using `startReceive()` + IRQ flag polling
- Comprehensive documentation in `docs/development-notes.md`
- Critical bootloader baud rate documentation (57600, not 115200)

### Changed
- Node identity now based on Ed25519 public key (not pseudo-random)
- Node name: `SPECTER-XXXX` derived from UID (e.g., `SPECTER-1811`)
- Memory usage: 51.7 KB flash (39.5%), 3.1 KB RAM (15.3%)
- Updated `flash.sh` and `platformio.ini` with correct 57600 baud rate

### Fixed
- **CRITICAL**: MeshCore companions now recognize the repeater (Ed25519 validation)
- **CRITICAL**: Receive no longer blocks forever (DIO1=RADIOLIB_NC polling fix)
- Radio configuration matches Heltec companion: 869.618 MHz, SF8, BW62.5 kHz

### Documentation
- Added `docs/development-notes.md`, critical lessons learned
- Updated `docs/protocol.md`, Ed25519 signature format
- Updated `docs/flashing.md`, 57600 baud requirement
- Updated `README.md`, dependencies, troubleshooting, Ed25519 overview

---

## [1.0.0] - Initial Release

### Added
- Basic MeshCore flood repeater implementation
- SX1262 driver via RadioLib 7.6.0
- STM32F103C8T6 support with CH340 USB-serial
- Auto-generated node name from UID
- Dedup cache (64 slots, circular buffer)
- ADVERT generation (every 12 hours + initial at boot)
- Flood relay with hop limiting and loop prevention

### Known Issues (Fixed in v1.1.0)
- ADVERT signature field was all zeros → companions ignored the node
- Blocking `radio.receive()` with DIO1=RADIOLIB_NC → no packets received
- Documentation stated 115200 baud → bootloader actually requires 57600

---

## Development Timeline

### Phase 1: Initial Hardware Bringup
- Pin mapping discovery from original DX-LR30 AT firmware
- RadioLib integration with SPI1 + RF switch pins
- Serial console via USART1 (ENABLE_HWSERIAL1 flag required)

### Phase 2: MeshCore Protocol Implementation
- Packet header parsing (route_type, payload_type, hop_count)
- Path hash tracking for loop prevention
- Dedup cache to avoid relay storms
- ADVERT payload format (flags, node name)

### Phase 3: Radio Parameter Tuning
- Discovered companion was configured at 869.618 MHz (not default 869.525)
- Confirmed SF=8, BW=62.5 kHz, CR=4/5, SyncWord=0x12

### Phase 4: Critical Fixes
- **Day 1**: "0 repeaters" in app → suspected radio params
- **Day 2**: Radio params matched, still not visible → suspected signature validation
- **Day 3**: Implemented Ed25519 signing → **REPEATER APPEARED!**
- **Day 4**: Discovered receive blocking issue → switched to polling mode
- **Day 5**: Flash failures at 115200 → discovered 57600 baud requirement

### Phase 5: Documentation & Polish
- Created comprehensive docs/ directory
- Documented all critical discoveries in development-notes.md
- Updated README with troubleshooting and Ed25519 overview
- Added warnings about baud rate and polling mode throughout codebase

---

## Versioning

This project follows [Semantic Versioning](https://semver.org/):
- MAJOR version: Breaking protocol or hardware changes
- MINOR version: New features, backward-compatible
- PATCH version: Bug fixes, documentation updates

---

## Contributing

See `docs/development-notes.md` for critical implementation details.

When reporting issues, include:
- Firmware version (check serial output on boot)
- Companion device and firmware version
- Radio parameters in use
- Serial monitor output showing the issue
- Whether `stm32flash -b 57600` succeeded or failed

---

## License

MIT License, see LICENSE file for details.
