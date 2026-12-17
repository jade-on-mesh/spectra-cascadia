#!/usr/bin/env bash
# flash.sh, flash SPECTER on DX-LR30 (STM32F103C8T6)
#
# Method: bootloader via physical buttons (more reliable than DTR/RTS on CH340)
#
# Usage:
#   ./flash.sh              -> flash the already-built .bin, preserve settings
#   ./flash.sh --build      -> build and flash
#   ./flash.sh --monitor    -> flash and open serial monitor
#   ./flash.sh --erase      -> erase entire flash and write .bin
#   ./flash.sh -f FIRMWARE  -> flash specific firmware

set -e

PORT=$(ls /dev/ttyUSB* /dev/ttyACM* 2>/dev/null | head -n 1)

if [ -z "$PORT" ]; then
    echo "No USB serial device found."
    exit 1
fi

BAUD=57600  # This board requires 57600, not 115200
FW=".pio/build/specter_xl/firmware.bin"
BUILD=false
MONITOR=false
ERASE=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --build)
            BUILD=true
            shift
            ;;
        --monitor)
            MONITOR=true
            shift
            ;;
        --erase)
            ERASE=true
            shift
            ;;
        -f)
            if [[ -z "${2:-}" || "$2" == -* ]]; then
                echo "Error: -f requires a file path." >&2
                exit 1
            fi
            FW="$2"
            shift 2
            ;;
        --help|-h)
            grep '^#' "$0" | head -11 | sed 's/^# \?//'
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

# Verify the firmware exists (unless --build will generate it)
if [[ "$BUILD" == false && ! -f "$FW" ]]; then
    echo "Error: Firmware not found: $FW" >&2
    exit 1
fi

# -- Build --------------------------------------------------------------------
if $BUILD; then
    echo "════════════════════════════════════════"
    echo " Building SPECTER..."
    echo "════════════════════════════════════════"
    pio run -e specter_xl
    echo ""
fi

# -- Verify firmware ----------------------------------------------------------
if [[ ! -f "$FW" ]]; then
    echo " ERROR: $FW was not found"
    echo "Run first: pio run -e specter_xl"
    exit 1
fi

SIZE=$(stat -c%s "$FW")
echo "Firmware: $FW ($SIZE bytes)"
echo ""

# -- Bootloader instructions --------------------------------------------------
echo "════════════════════════════════════════"
echo " BOOTLOADER ENTRY (manual mode)"
echo "════════════════════════════════════════"
echo ""
echo "Using $PORT"
echo ""
echo "  1. Hold       [BOOT0]"
echo "  2. Press/release [RESET]"
echo "  3. Press ENTER to start flashing"
echo "  3. Release    [BOOT0] after flash begins"
echo ""
read -r

if $ERASE; then
    # -- Flash --------------------------------------------------------------------
    echo "Flashing -> $PORT @ ${BAUD}..."
    stm32flash \
        -w "$FW" \
        -v \
        -R \
        -b "$BAUD" \
        "$PORT"

    echo ""
    echo "════════════════════════════════════════"
    echo " SPECTER flashed successfully"
    echo "════════════════════════════════════════"
else
    # -- Split --------------------------------------------------------------------
    dd if="$FW" of=part1.bin bs=1024 count=62 2> /dev/null
    dd if="$FW" of=part2.bin bs=1024 skip=64 2> /dev/null

    # -- Flash --------------------------------------------------------------------
    echo "Flashing -> $PORT @ ${BAUD}..."
    stm32flash \
        -e 0 \
        -w "part1.bin" \
        -i "rts,-dtr,dtr:-rts,-dtr,dtr" \
        -v \
        -b "$BAUD" \
        -S 0x08000000:0xF800 \
        "$PORT"

    stm32flash \
        -e 0 \
        -w "part2.bin" \
        -v \
        -R \
        -b "$BAUD" \
        -S 0x08010000:0x10000 \
        -g 0x08000000 \
        "$PORT"

    rm part1.bin part2.bin

    echo ""
    echo "═══════════════════════════════════════════════════"
    echo " SPECTER flashed successfully - Settings preserved "
    echo "═══════════════════════════════════════════════════"
fi

# -- Serial monitor (optional) ------------------------------------------------
if $MONITOR; then
    echo ""
    echo "Opening serial monitor (Ctrl+] to exit)..."
    sleep 1
    python3 -m serial.tools.miniterm --eol LF "$PORT" "$BAUD"
fi