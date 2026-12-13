# v1.19.0.2.1-dio1-test2

**test2** fixes test1's dead GPIO wakes (the build disables HAL EXTI, which made `attachInterrupt()` a no-op): EXTI is now set up by registers, so DIO1 and the console wake the chip and USB works in `stop`. `stop` also works on boards without DIO1: the RTC alarm then polls the radio every 5–50 ms (a third of the preamble time).

**Test build for [issue #1](https://github.com/jade-on-mesh/spectra-cascadia/issues/1): DIO1 on PC15.** XL (128 KB) only, not for general use. Based on v1.19.0.2.1; source on the [`dio1-irq-test`](https://github.com/jade-on-mesh/spectra-cascadia/tree/dio1-irq-test) branch.

- **Boot self-test:** a CAD checks that PC15 follows DIO1. The banner says `DIO1: wired to PC15` or `DIO1: not wired, polling the radio` (older boards carry on polling as before).
- **`set radio.irq off|dio1|stop`** (RAM only; every reboot returns to `off`):
  - `off`: stock, polls the radio over SPI every 1 ms loop.
  - `dio1`: skips the SPI poll while DIO1 is low (needs DIO1).
  - `stop`: `dio1` plus STOP mode while idle, woken by DIO1, the console RX pin, or an LSI RTC alarm (~200 ms with DIO1, 5–50 ms without). The ADC is powered down between battery readings.
- **`get radio.irq`:** wake counts by source, % of time stopped, measured LSI rate.

In `stop`, the first character typed on the console only wakes the chip: press Enter once first; the console then stays awake 30 s after the last keystroke. If anything hangs, the watchdog reboots within 8 s, back to `off`.

**Flashing:** download the `.hex` for your region from this folder. First install with an ST-Link (STM32CubeProgrammer, full chip erase off) or the BOOT0 + RESET buttons and a serial flasher. A node already on Spectra-Cascadia XL v1.18.0.2.1 or later can take it over USB (type `bootloader`, then flash at 115200 8E1). Settings are kept.

**Please report** in issue #1: the banner's DIO1 line, idle current in `off`, `dio1` and `stop`, and whether it still repeats in `stop`.
